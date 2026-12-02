#!/usr/bin/env bash
#Certificados para el mTLS de gRPC, de Kafka y del REST interno entre Nginx y api-rest
#Cada servicio tiene un solo certificado como identidad y lo usa en todas sus conexiones
#Se crea una CA propia y un certificado por identidad firmado por esa CA
#Cada lado de una conexión presenta su certificado y revisa que el del otro esté firmado por la
#misma CA, y eso es la "m" de mTLS, autenticación mutua
#
#Modo de uso con bash certs.sh o make certs, que generan la carpeta certs/
#Si se vuelven a generar hay que recrear los Secrets y reiniciar los Pods, y make deploy lo hace
#En Git Bash de Windows, MSYS_NO_PATHCONV en 1 evita que -subj "/CN=..." se convierta en una ruta
set -euo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1
mkdir -p certs

#Paso 1, la autoridad certificadora (CA) en la que confían todos
openssl genrsa -out certs/ca.key 4096
openssl req -new -x509 -days 3650 -key certs/ca.key -out certs/ca.crt -subj "/CN=C2-CA"

#Paso 2, un certificado por identidad con issue <nombre> [SAN]
#El SAN (Subject Alternative Name) son los nombres con los que se llega a ese servidor
#El cliente revisa que el nombre al que se conectó esté en el SAN, y si no lo está rechaza la conexión
#Los certificados que solo usan los clientes (api-rest y grpcurl) no necesitan SAN
#No se pone extendedKeyUsage, así el mismo certificado sirve como servidor y como cliente, que es
#lo que necesitan scan, hardening y nginx-gateway
issue() {
  local name=$1 san=${2:-}
  openssl genrsa -out "certs/$name.key" 2048
  openssl req -new -key "certs/$name.key" -out "certs/$name.csr" -subj "/CN=$name"
  if [ -n "$san" ]; then
    openssl x509 -req -days 365 -in "certs/$name.csr" \
      -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -out "certs/$name.crt" \
      -extfile <(printf "subjectAltName=%s" "$san")
  else
    openssl x509 -req -days 365 -in "certs/$name.csr" \
      -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -out "certs/$name.crt"
  fi
}

#Backends como servidores, a los que Nginx les habla con grpc_ssl_name y el nombre del servicio
#scan y hardening también los usan como clientes al llamar a GetMachine
#localhost y 127.0.0.1 sirven para probar con grpcurl directo a un Pod por kubectl port-forward
for svc in machines scan hardening; do
  issue "$svc" "DNS:$svc,DNS:$svc.default.svc.cluster.local,DNS:localhost,IP:127.0.0.1"
done

#Gateway como servidor en el puerto 9000, al que se conectan api-rest, scan, hardening y grpcurl con
#el nombre nginx-gateway, y como cliente hacia los backends
#localhost y 127.0.0.1 sirven para grpcurl por port-forward al puerto 9000
issue nginx-gateway "DNS:nginx-gateway,DNS:nginx-gateway.default.svc.cluster.local,DNS:localhost,IP:127.0.0.1"

#api-rest como cliente gRPC hacia el gateway y como servidor HTTPS para Nginx en el puerto 8080
issue api-rest "DNS:api-rest,DNS:api-rest.default.svc.cluster.local,DNS:localhost,IP:127.0.0.1"

#Broker de Kafka como servidor para todos los servicios
#localhost lo usan la readinessProbe y las herramientas kafka-*.sh dentro del Pod
issue kafka "DNS:kafka,DNS:kafka.default.svc.cluster.local,DNS:localhost,IP:127.0.0.1"
#Kafka, que es Java, lee la llave y el certificado de un solo archivo PEM (keystore) con ambos
cat certs/kafka.key certs/kafka.crt > certs/kafka-keystore.pem

#Solo clientes, audit como consumidor de Kafka y grpcurl para las pruebas
issue audit
issue grpcurl

rm -f certs/*.csr certs/*.srl
echo "Certificados generados en certs/:"
ls certs
