#Se construye desde la raíz del proyecto (build.context con punto en docker-compose.yml) para poder
#copiar el go.mod único, common/ y los paquetes de Kafka (events/ y kafkax/)
FROM golang:1.26-alpine AS build
WORKDIR /app
#Primero solo las dependencias, para que Docker las reutilice entre builds
COPY go.mod go.sum ./
RUN go mod download
COPY common/ common/
COPY events/ events/
COPY kafkax/ kafkax/
COPY service_audit/ service_audit/
RUN go build -o /app/main ./service_audit

FROM alpine:latest
WORKDIR /app
COPY --from=build /app/main .
CMD ["./main"]
