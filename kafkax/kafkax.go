// Funciones pequeñas sobre segmentio/kafka-go
package kafkax

import (
	"context"       //Cancelación del consumidor al apagar el servicio
	"crypto/tls"    //mTLS hacia el broker en Kubernetes
	"encoding/json" //Codificación de los eventos en JSON
	"errors"        //Comparación de errores (context.Canceled)
	"fmt"           //Formato de errores
	"log"           //Mensajes en el log
	"net"           //Dirección del controlador
	"strconv"       //Puerto del controlador como texto
	"time"          //Esperas entre reintentos

	"github.com/segmentio/kafka-go" //Cliente de Kafka para Go
	"go.opentelemetry.io/otel"      //Trazas y métricas
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"c2/common" //GetEnv, carga de certificados para mTLS y logs con contexto
)

// Trazas y contadores de eventos, que no hacen nada si InitTelemetry no se llamó, como en docker-compose
var (
	tracer = otel.Tracer("c2/kafkax")
	meter  = otel.Meter("c2/kafkax")
	//En Prometheus aparecen como c2_events_published_total por tópico y c2_events_consumed_total por tópico y grupo
	eventsPublished, _ = meter.Int64Counter("c2.events.published", metric.WithDescription("Eventos publicados en Kafka"))
	eventsConsumed, _  = meter.Int64Counter("c2.events.consumed", metric.WithDescription("Eventos de Kafka procesados por un consumer group"))
)

// Adaptador para que OpenTelemetry escriba y lea la cabecera traceparent en un mensaje de Kafka
// Une la parte síncrona (gRPC) con la asíncrona (Kafka) en una sola traza, porque el productor
// escribe la traza en el mensaje y el consumidor la continúa al leerlo
type headerCarrier struct{ msg *kafka.Message }

func (c headerCarrier) Get(key string) string {
	for _, h := range c.msg.Headers {
		if h.Key == key {
			return string(h.Value)
		}
	}
	return ""
}

func (c headerCarrier) Set(key, value string) {
	for i, h := range c.msg.Headers {
		if h.Key == key {
			c.msg.Headers[i].Value = []byte(value)
			return
		}
	}
	c.msg.Headers = append(c.msg.Headers, kafka.Header{Key: key, Value: []byte(value)})
}

func (c headerCarrier) Keys() []string {
	keys := make([]string, 0, len(c.msg.Headers))
	for _, h := range c.msg.Headers {
		keys = append(keys, h.Key)
	}
	return keys
}

// Cabecera event-type de un mensaje, que agrega Publish
// En response.actions distingue IncidentContained, MachineReleased y LabReset, que comparten tópico
func EventType(msg kafka.Message) string { return headerCarrier{&msg}.Get("event-type") }

// Configuración mTLS para hablar con el broker, o nil si KAFKA_TLS_DIR no existe, como en
// docker-compose donde Kafka va sin TLS
// El servicio presenta su certificado y exige que el SAN del broker tenga el host de la dirección,
// por ejemplo kafka
// Un certificado que no se puede leer es un error de despliegue y el servicio no arranca
func clientTLS(broker string) *tls.Config {
	dir := common.GetEnv("KAFKA_TLS_DIR", "")
	if dir == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(broker)
	if err != nil {
		log.Fatalf("invalid kafka address %q: %v", broker, err)
	}
	cfg, err := common.LoadClientTLSConfig(dir, host)
	if err != nil {
		log.Fatalf("kafka mTLS setup failed: %v", err)
	}
	return cfg
}

// Dialer de kafka-go, el mismo que usa kafka.Dial, con TLS si está activo
func dialer(broker string) *kafka.Dialer {
	return &kafka.Dialer{
		Timeout:   10 * time.Second,
		DualStack: true,
		TLS:       clientTLS(broker), //Con nil la conexión va sin TLS
	}
}

// Creación del tópico si no existe, donde las particiones definen el paralelismo máximo de un consumer group
func EnsureTopic(broker, topic string, partitions int) error {
	d := dialer(broker)
	conn, err := d.Dial("tcp", broker)
	if err != nil {
		return err
	}
	defer conn.Close()

	controller, err := conn.Controller()
	if err != nil {
		return err
	}
	ctrl, err := d.Dial("tcp", net.JoinHostPort(controller.Host, strconv.Itoa(controller.Port)))
	if err != nil {
		return err
	}
	defer ctrl.Close()

	return ctrl.CreateTopics(kafka.TopicConfig{
		Topic:             topic,
		NumPartitions:     partitions,
		ReplicationFactor: 1, //En producción se usarían 3 réplicas
	})
}

// Creación de varios tópicos con reintentos, porque con docker compose todo arranca a la vez y
// Kafka tarda unos segundos en estar listo
func EnsureTopics(broker string, topics []string, partitions int) error {
	var lastErr error
	for attempt := 1; attempt <= 10; attempt++ { //Hasta 10 intentos, con una espera entre cada uno
		lastErr = nil
		for _, topic := range topics {
			if err := EnsureTopic(broker, topic, partitions); err != nil {
				lastErr = err
				break
			}
		}
		if lastErr == nil {
			log.Printf("kafka topics ready: %v (%d partitions)", topics, partitions)
			return nil
		}
		log.Printf("kafka not ready (attempt %d/10): %v", attempt, lastErr)
		time.Sleep(time.Duration(attempt) * time.Second)
	}
	return fmt.Errorf("giving up creating kafka topics: %w", lastErr)
}

// Productor de un tópico, donde los mensajes con la misma llave caen siempre en la misma partición
// y se conserva el orden por llave, que en este proyecto es el machine_id
func NewWriter(brokers []string, topic string) *kafka.Writer {
	w := &kafka.Writer{
		Addr:         kafka.TCP(brokers...),
		Topic:        topic,
		Balancer:     &kafka.Hash{},    //La partición sale del hash de la llave
		RequiredAcks: kafka.RequireAll, //Se espera la confirmación de todas las réplicas sincronizadas
		BatchTimeout: 10 * time.Millisecond,
	}
	if cfg := clientTLS(brokers[0]); cfg != nil { //mTLS en Kubernetes
		w.Transport = &kafka.Transport{TLS: cfg}
	}
	//El contador se publica en 0 desde el arranque, porque si la serie apareciera hasta el primer
	//evento Prometheus tomaría ese primer valor como base y rate o increase no contarían los eventos
	//del primer envío
	eventsPublished.Add(context.Background(), 0, metric.WithAttributes(attribute.String("topic", topic)))
	return w
}

// Publicación de un evento en JSON con su llave y la cabecera event-type, en una función común
// para scan y hardening
// Se abre un span publish con el nombre del tópico (tipo productor), se escribe la traza en las
// cabeceras del mensaje (traceparent) y se suma 1 a c2_events_published_total del tópico
func Publish(ctx context.Context, w *kafka.Writer, key, eventType string, evt any) (err error) {
	payload, err := json.Marshal(evt)
	if err != nil {
		return fmt.Errorf("could not encode event: %w", err)
	}
	ctx, span := tracer.Start(ctx, "publish "+w.Topic,
		trace.WithSpanKind(trace.SpanKindProducer),
		trace.WithAttributes(
			attribute.String("messaging.system", "kafka"),
			attribute.String("messaging.destination.name", w.Topic),
			attribute.String("messaging.kafka.message.key", key),
		))
	defer func() { common.EndSpan(span, err) }()

	msg := kafka.Message{
		Key:     []byte(key),
		Value:   payload,
		Headers: []kafka.Header{{Key: "event-type", Value: []byte(eventType)}},
	}
	otel.GetTextMapPropagator().Inject(ctx, headerCarrier{&msg}) //Se agrega la cabecera traceparent
	if err = w.WriteMessages(ctx, msg); err != nil {
		return err
	}
	eventsPublished.Add(ctx, 1, metric.WithAttributes(attribute.String("topic", w.Topic)))
	return nil
}

// Procesamiento de un solo mensaje, que regresa un error si falló
type Handler func(ctx context.Context, msg kafka.Message) error

// Unión a un consumer group y procesamiento de mensajes hasta que se cancela ctx
// El commit del offset se hace solo después de que el handler termina, así que la entrega es al
// menos una vez y los handlers deben ser idempotentes
// Recibe varios tópicos para que cada réplica sea un solo miembro del grupo y reciba una
// partición de cada tópico
func Consume(ctx context.Context, brokers []string, topics []string, groupID string, handle Handler) error {
	r := kafka.NewReader(kafka.ReaderConfig{
		Brokers:     brokers,
		GroupTopics: topics,
		GroupID:     groupID,
		StartOffset: kafka.FirstOffset, //Un grupo nuevo empieza desde el principio del tópico
		MinBytes:    1,
		MaxBytes:    10e6,
		//MaxWait es cuánto espera el broker antes de responder que no hay mensajes nuevos, 10 s por defecto
		//r.Close() espera a que termine esa consulta, y si el proceso termina antes no sale del grupo y
		//sus particiones quedan sin dueño unos 30 s, hasta el session timeout
		//Con 1 s el miembro sale del grupo al apagarse y Kafka reparte sus particiones de inmediato
		MaxWait: time.Second,
		Dialer:  dialer(brokers[0]), //Con TLS si existe KAFKA_TLS_DIR
	})
	defer r.Close() //Al cerrar, el miembro sale del grupo y Kafka reparte sus particiones de inmediato

	for _, topic := range topics { //Contadores en 0 desde el arranque, igual que en NewWriter
		eventsConsumed.Add(ctx, 0, metric.WithAttributes(attribute.String("topic", topic), attribute.String("group", groupID)))
	}

	log.Printf("consumer group %q subscribed to %v", groupID, topics)
	for {
		msg, err := r.FetchMessage(ctx) //Sin commit automático
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}

		//Se continúa la traza que escribió el productor en la cabecera traceparent con un span process
		//del tópico (tipo consumidor), y lo que haga el handler, como el UPDATE en Postgres, queda dentro
		//msgCtx se sigue cancelando con ctx al apagar el servicio
		msgCtx := otel.GetTextMapPropagator().Extract(ctx, headerCarrier{&msg})
		msgCtx, span := tracer.Start(msgCtx, "process "+msg.Topic,
			trace.WithSpanKind(trace.SpanKindConsumer),
			trace.WithAttributes(
				attribute.String("messaging.system", "kafka"),
				attribute.String("messaging.destination.name", msg.Topic),
				attribute.String("messaging.consumer.group.name", groupID),
				attribute.Int("messaging.destination.partition.id", msg.Partition),
				attribute.Int64("messaging.kafka.offset", msg.Offset),
			))
		err = processWithRetry(msgCtx, handle, msg, 3)
		if err != nil {
			//En producción el mensaje se publicaría en un tópico dead-letter, por ejemplo scan.dlp.completed.dlq
			common.LogError(msgCtx, "giving up on topic=%s partition=%d offset=%d: %v", msg.Topic, msg.Partition, msg.Offset, err)
		} else {
			eventsConsumed.Add(msgCtx, 1, metric.WithAttributes(attribute.String("topic", msg.Topic), attribute.String("group", groupID)))
		}
		common.EndSpan(span, err)

		if err := r.CommitMessages(ctx, msg); err != nil {
			if errors.Is(err, context.Canceled) { //El servicio se apagó justo aquí y el mensaje se volverá a entregar (al menos una vez)
				return nil
			}
			return err
		}
	}
}

func processWithRetry(ctx context.Context, h Handler, msg kafka.Message, attempts int) error {
	var err error
	for i := 1; i <= attempts; i++ {
		if err = h(ctx, msg); err == nil {
			return nil
		}
		common.LogError(ctx, "attempt %d/%d failed: %v", i, attempts, err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(i) * 500 * time.Millisecond):
		}
	}
	return err
}
