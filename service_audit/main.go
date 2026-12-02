// Servicio de auditoría, otro grupo de consumidores sobre los mismos tópicos que machines
// Solo escribe un registro de auditoría en su log
package main

import (
	"context"   //Cancelación del consumidor al apagar el servicio
	"log"       //Mensajes en el log, que son el registro de auditoría
	"os/signal" //Captura de SIGTERM para el apagado ordenado
	"syscall"   //Señales SIGINT y SIGTERM

	"github.com/segmentio/kafka-go" //Mensajes de Kafka

	"c2/common" //GetEnv, logs con contexto y telemetría
	"c2/events" //Tópicos y grupos de Kafka
	"c2/kafkax" //Creación de tópicos y consumo en Kafka
)

func handle(ctx context.Context, msg kafka.Message) error { //ctx trae la traza del productor, propagada por kafkax.Consume
	eventType := ""
	for _, h := range msg.Headers { //La cabecera event-type la agrega el productor en kafkax.Publish
		if h.Key == "event-type" {
			eventType = string(h.Value)
		}
	}
	common.LogInfo(ctx, "[audit] %s %s machine=%s (partition=%d offset=%d) %s",
		msg.Topic, eventType, msg.Key, msg.Partition, msg.Offset, msg.Value)
	return nil
}

func main() {
	defer common.InitTelemetry("audit")() //Trazas, métricas y logs, solo si existe OTEL_EXPORTER_OTLP_ENDPOINT

	broker := common.GetEnv("KAFKA_BROKER", "kafka:9092")
	if err := kafkax.EnsureTopics(broker, events.AllTopics, events.Partitions); err != nil {
		log.Fatalf("ensure topics: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Println("audit-service started")
	if err := kafkax.Consume(ctx, []string{broker}, events.AllTopics, events.GroupAudit, handle); err != nil {
		log.Fatal(err)
	}
}
