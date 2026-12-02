#Se construye desde la raíz del proyecto (build.context con punto en docker-compose.yml) para poder
#copiar el go.mod único, el código generado de gRPC (proto_gen/) y common/
FROM golang:1.26-alpine AS build
WORKDIR /app
#Primero solo las dependencias, para que Docker las reutilice entre builds
COPY go.mod go.sum ./
RUN go mod download
COPY proto_gen/ proto_gen/
COPY common/ common/
COPY api_rest/ api_rest/
RUN go build -o /app/main ./api_rest

FROM alpine:latest
WORKDIR /app
COPY --from=build /app/main .
EXPOSE 8080
CMD ["./main"]
