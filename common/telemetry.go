package common

//Observabilidad con los 3 pilares de OpenTelemetry
//
//Las trazas van por OTLP al Collector y de ahí a Jaeger, y muestran qué pasó en una petición paso a paso
//Las métricas van por OTLP al Collector y de ahí a Prometheus, como llamadas por segundo y latencia
//Los logs van por OTLP al Collector y de ahí a Loki, y además salen en JSON por la salida estándar
//Grafana muestra los tres
//
//Los servicios no hablan con Jaeger, Prometheus ni Loki, solo envían todo al Collector con OTLP y
//el Collector lo reparte, así que cambiar de herramienta no obliga a tocar el código
//
//Se activa solo si existe OTEL_EXPORTER_OTLP_ENDPOINT, que definen los manifiestos de Kubernetes
//docker-compose no la define, así que ahí no se envía nada y los logs salen solo por la salida estándar

import (
	"context"  //Contexto de cada petición, que lleva la traza
	"fmt"      //Formato de los mensajes de LogInfo y LogError
	"log"      //Aviso si no se pudo configurar la telemetría
	"log/slog" //Logs estructurados en JSON
	"os"       //Salida estándar para los logs en JSON
	"time"     //Intervalo de envío de métricas y tiempo máximo al apagar

	"go.opentelemetry.io/contrib/bridges/otelslog" //Puente para que los logs de slog también salgan por OTLP
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Configuración de los proveedores globales de trazas, métricas y logs
// Regresa la función que envía lo pendiente al apagar, y se usa al inicio de main con
// defer common.InitTelemetry("scan")()
func InitTelemetry(serviceName string) func() {
	endpoint := GetEnv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	if endpoint == "" {
		return func() {} //Sin telemetría, como en docker-compose
	}
	ctx := context.Background()

	//El recurso indica quién envía los datos, y service.instance.id es el nombre del Pod
	//(INSTANCE_ID por la Downward API), lo que permite separar las 3 réplicas en Grafana y en Jaeger
	res, err := resource.New(ctx,
		resource.WithTelemetrySDK(),
		resource.WithAttributes(
			attribute.String("service.name", serviceName),
			attribute.String("service.instance.id", GetEnv("INSTANCE_ID", "unknown")),
		),
	)
	if err != nil {
		log.Printf("WARNING: telemetry disabled: %v", err)
		return func() {}
	}

	//Los 3 exportadores leen OTEL_EXPORTER_OTLP_ENDPOINT, que apunta al Collector por gRPC sin TLS en el puerto 4317
	traceExp, err1 := otlptracegrpc.New(ctx)
	metricExp, err2 := otlpmetricgrpc.New(ctx)
	logExp, err3 := otlploggrpc.New(ctx)
	if err1 != nil || err2 != nil || err3 != nil {
		log.Printf("WARNING: telemetry disabled: %v %v %v", err1, err2, err3)
		return func() {}
	}

	//Trazas, el Batcher junta los spans y los envía en grupos sin frenar las peticiones
	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(traceExp), sdktrace.WithResource(res))
	otel.SetTracerProvider(tp)
	//Propagador W3C que escribe y lee la cabecera traceparent para que la traza continúe en el
	//siguiente servicio, en la metadata de gRPC o en las cabeceras del mensaje de Kafka (ver kafkax)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))

	//Métricas, enviadas cada 10 s porque el valor por defecto de 60 s es lento para una demo
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp, sdkmetric.WithInterval(10*time.Second))),
		sdkmetric.WithResource(res),
	)
	otel.SetMeterProvider(mp)

	//Logs, cada uno va a dos lugares, JSON en la salida estándar para kubectl logs y OTLP hacia Loki
	//log.Printf también pasa por slog, aunque sin trace_id porque no recibe el contexto
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewBatchProcessor(logExp)), sdklog.WithResource(res))
	global.SetLoggerProvider(lp)
	slog.SetDefault(slog.New(slog.NewMultiHandler(
		traceIDHandler{slog.NewJSONHandler(os.Stdout, nil)},
		otelslog.NewHandler(serviceName, otelslog.WithLoggerProvider(lp)),
	)))
	slog.Info("telemetry enabled", "service", serviceName, "endpoint", endpoint)

	return func() { //Al apagar se envía lo que quedó en los buffers antes de salir
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tp.Shutdown(ctx)
		mp.Shutdown(ctx)
		lp.Shutdown(ctx)
	}
}

// Handler que agrega trace_id y span_id a los logs en JSON de la salida estándar cuando el log se
// escribe con contexto (LogInfo o LogError), y con ese trace_id se busca la traza en Jaeger
// Por OTLP no hace falta, porque el puente otelslog ya envía la traza junto con cada log
type traceIDHandler struct{ slog.Handler }

func (h traceIDHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r = r.Clone() //El registro también lo usa el otro handler, así que se modifica una copia
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceIDHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceIDHandler{h.Handler.WithAttrs(attrs)}
}

func (h traceIDHandler) WithGroup(name string) slog.Handler {
	return traceIDHandler{h.Handler.WithGroup(name)}
}

// Equivalente a log.Printf que recibe el contexto de la petición, así el log lleva el trace_id en
// kubectl logs y en Loki, y en Grafana se puede saltar del log a su traza en Jaeger
func LogInfo(ctx context.Context, format string, args ...any) {
	slog.InfoContext(ctx, fmt.Sprintf(format, args...))
}

// Equivalente a LogInfo con nivel ERROR
func LogError(ctx context.Context, format string, args ...any) {
	slog.ErrorContext(ctx, fmt.Sprintf(format, args...))
}

// Cierre de un span, marcado como fallido si hubo error, lo que en Jaeger se ve en rojo
func EndSpan(span trace.Span, err error) {
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	span.End()
}
