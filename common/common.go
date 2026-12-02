// Código compartido por todos los servicios Go del proyecto
// Registro en Consul, variables de entorno y funciones de apoyo para gRPC
package common

import (
	"bytes"         //Cuerpo de las peticiones a Consul
	"context"       //Contexto de las llamadas gRPC
	"encoding/json" //Codificación del registro en JSON
	"fmt"           //Formato de cadenas y errores
	"log"           //Mensajes en el log
	"net"           //Puerto TCP del servidor gRPC
	"net/http"      //Peticiones HTTP a la API de Consul
	"os"            //Variables de entorno
	"os/signal"     //Captura de SIGTERM para el apagado ordenado
	"syscall"       //Señales SIGINT y SIGTERM
	"time"          //Esperas entre reintentos

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc" //Trazas y métricas de cada llamada gRPC
	"google.golang.org/grpc"                                                      //Servidor y cliente gRPC
	"google.golang.org/grpc/credentials/insecure"                                 //Conexión sin TLS cuando no hay certificados, como en docker-compose
	"google.golang.org/grpc/health"                                               //Servicio estándar de salud de gRPC
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"   //Cabeceras de gRPC (metadata)
	"google.golang.org/grpc/reflection" //Descubrimiento de servicios para grpcurl
)

func GetEnv(key, fallback string) string { //Valor de una variable de entorno, o el valor por defecto si no existe
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Registro de la réplica en Consul con su id, su dirección y el health check que Consul ejecuta
// Se reintenta porque depends_on solo garantiza que el contenedor de Consul arrancó, no que su
// API esté lista
// Si consulAddr está vacío, como en Kubernetes, no se hace nada, porque Kubernetes ya sabe qué
// réplicas existen y si están sanas con el Service y la readinessProbe
func RegisterWithConsul(consulAddr, id, name string, port int, check map[string]any) error {
	if consulAddr == "" {
		log.Printf("CONSUL_HTTP_ADDR not set: skipping Consul registration for %s", id)
		return nil
	}
	payload := map[string]any{
		"ID":      id,   //ID único por réplica (scan-1, scan-2 y así)
		"Name":    name, //Nombre compartido con el que Consul agrupa las réplicas
		"Address": id,   //Docker resuelve el nombre del contenedor por DNS
		"Port":    port,
		"Check":   check,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	var lastErr error
	for attempt := 1; attempt <= 10; attempt++ { //Hasta 10 intentos, con esperas crecientes de 1 s, 2 s, 3 s y así
		req, err := http.NewRequest(http.MethodPut, consulAddr+"/v1/agent/service/register", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				log.Printf("registered %s with Consul at %s", id, consulAddr)
				return nil
			}
			lastErr = fmt.Errorf("consul returned status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(time.Duration(attempt) * time.Second)
	}
	return fmt.Errorf("giving up registering with consul: %w", lastErr)
}

// Baja de la réplica en Consul al apagarla, para que Consul y los gateways dejen de enviarle
// tráfico de inmediato en lugar de esperar a que falle el health check
func DeregisterFromConsul(consulAddr, id string) {
	if consulAddr == "" { //Sin Consul, como en Kubernetes, no hay nada que dar de baja
		return
	}
	req, err := http.NewRequest(http.MethodPut, consulAddr+"/v1/agent/service/deregister/"+id, nil)
	if err != nil {
		log.Printf("failed to build deregister request: %v", err)
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("failed to deregister %s from consul: %v", id, err)
		return
	}
	resp.Body.Close()
	log.Printf("deregistered %s from consul", id)
}

// Health check que Consul usa para un servidor gRPC, que llama cada 5 s al servicio estándar
// grpc.health.v1.Health de la réplica
func GRPCCheck(id string, port int) map[string]any {
	return map[string]any{
		"GRPC":                           fmt.Sprintf("%s:%d", id, port),
		"GRPCUseTLS":                     false,
		"Interval":                       "5s",
		"Timeout":                        "2s",
		"DeregisterCriticalServiceAfter": "1m", //Si sigue caída 1 minuto Consul la da de baja
	}
}

// Interceptor que agrega la cabecera x-instance-id a cada respuesta gRPC para ver qué réplica
// respondió, igual que withInstanceHeader en el REST
func InstanceHeaderInterceptor(instanceID string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		grpc.SetHeader(ctx, metadata.Pairs("x-instance-id", instanceID))
		return handler(ctx, req)
	}
}

// Arranque del servidor gRPC de un backend, con todo lo que es igual en los tres servicios
// Interceptor x-instance-id
// Servicio estándar de salud grpc.health.v1, que consultan Consul y las probes
// Reflection, para que grpcurl liste y describa los servicios sin el .proto
// Registro en Consul y apagado ordenado con baja en Consul y GracefulStop
// mTLS si existe GRPC_TLS_DIR, con un puerto aparte sin TLS solo para las probes
// OpenTelemetry con otelgrpc, un span y métricas por cada llamada recibida
// registerServices recibe el servidor para registrar los servicios propios, por ejemplo
// RegisterScanServiceServer
func ServeGRPC(serviceName string, port int, registerServices func(*grpc.Server)) {
	instanceID := GetEnv("INSTANCE_ID", "unknown")
	consulAddr := GetEnv("CONSUL_HTTP_ADDR", "") //Vacía en Kubernetes porque no se usa Consul, y docker-compose sí la define

	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		log.Fatalf("failed to listen on :%d: %v", port, err)
	}

	healthSrv := health.NewServer() //Estado SERVING mientras el proceso esté vivo
	opts := []grpc.ServerOption{
		grpc.UnaryInterceptor(InstanceHeaderInterceptor(instanceID)),
		//Cada llamada recibida abre un span que continúa la traza de la cabecera traceparent
		//y suma a las métricas rpc.server (llamadas, duración y código de respuesta)
		//Sin InitTelemetry, como en docker-compose, los proveedores globales no hacen nada
		grpc.StatsHandler(otelgrpc.NewServerHandler()),
	}

	//Con mTLS, solo en Kubernetes, el puerto principal exige el certificado del cliente
	var healthOnly *grpc.Server
	if dir := TLSDir(); dir != "" {
		creds, err := LoadServerTLSCredentials(dir)
		if err != nil {
			log.Fatalf("mTLS setup failed: %v", err)
		}
		opts = append(opts, grpc.Creds(creds))

		//Las probes grpc de Kubernetes no hablan TLS, así que un segundo servidor sin TLS atiende
		//solo el servicio de salud con el mismo healthSrv
		//No expone ningún dato, porque los RPC de c2 siguen solo en el puerto principal con mTLS
		healthOnly = grpc.NewServer()
		healthpb.RegisterHealthServer(healthOnly, healthSrv)
		healthLis, err := net.Listen("tcp", fmt.Sprintf(":%d", HealthPort))
		if err != nil {
			log.Fatalf("failed to listen on :%d: %v", HealthPort, err)
		}
		go healthOnly.Serve(healthLis)
		log.Printf("mTLS enabled (certs in %s); plaintext health check on :%d", dir, HealthPort)
	}

	srv := grpc.NewServer(opts...)
	registerServices(srv)
	healthpb.RegisterHealthServer(srv, healthSrv)
	reflection.Register(srv)

	if err := RegisterWithConsul(consulAddr, instanceID, serviceName, port, GRPCCheck(instanceID, port)); err != nil {
		log.Printf("WARNING: %v", err) //No es fatal porque el servicio funciona, aunque los gateways no lo verán
	}

	//Apagado ordenado, al recibir SIGTERM la réplica se da de baja en Consul antes de terminar
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down %s", instanceID)
		DeregisterFromConsul(consulAddr, instanceID)
		srv.GracefulStop() //Se terminan las llamadas en curso y luego se detiene el servidor
		if healthOnly != nil {
			healthOnly.Stop()
		}
	}()

	log.Printf("%s [%s] gRPC listening on :%d", serviceName, instanceID, port)
	if err := srv.Serve(lis); err != nil {
		log.Fatal(err)
	}
}

// Conexión gRPC hacia addr, que se abre en la primera llamada, así que no importa si el destino
// todavía no está listo cuando arranca el servicio
// Sin GRPC_TLS_DIR, como en docker-compose, va sin TLS
// Con GRPC_TLS_DIR, en Kubernetes, usa mTLS, presenta el certificado propio y exige que el SAN del
// servidor tenga el nombre del host de addr, por ejemplo nginx-gateway
func DialGRPC(addr string) (*grpc.ClientConn, error) {
	creds := insecure.NewCredentials()
	if dir := TLSDir(); dir != "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid gRPC address %q: %w", addr, err)
		}
		creds, err = LoadClientTLSCredentials(dir, host)
		if err != nil {
			return nil, err
		}
	}
	return grpc.NewClient(addr,
		grpc.WithTransportCredentials(creds),
		grpc.WithStatsHandler(otelgrpc.NewClientHandler()), //Span por llamada y envío de traceparent al servidor
	)
}
