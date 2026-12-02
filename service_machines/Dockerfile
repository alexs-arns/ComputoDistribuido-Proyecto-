#Se construye desde la raíz del proyecto (build.context con punto en docker-compose.yml) para poder
#copiar el go.mod único, el código generado de gRPC (proto_gen/), common/ y Kafka (events/ y kafkax/)
FROM golang:1.26-alpine AS build
WORKDIR /app
#Primero solo las dependencias, para que Docker las reutilice entre builds
COPY go.mod go.sum ./
RUN go mod download
COPY proto_gen/ proto_gen/
COPY common/ common/
COPY events/ events/
COPY kafkax/ kafkax/
#machines solo usa LAB_MODE y la lectura del inventario de labssh, sin conexión SSH
COPY labssh/ labssh/
COPY service_machines/ service_machines/
RUN go build -o /app/main ./service_machines

FROM alpine:latest
WORKDIR /app
COPY --from=build /app/main .
EXPOSE 50051
CMD ["./main"]
