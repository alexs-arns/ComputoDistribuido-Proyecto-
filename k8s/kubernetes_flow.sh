#!/usr/bin/env bash
#Despliegue del proyecto en Minikube, en orden
#Antes de correrlo se ejecuta make build_all, que construye las 6 imágenes dentro de Minikube, y
#make mount_data en otra terminal que se deja abierta
#Se puede correr varias veces, porque kubectl apply solo cambia lo que sea distinto
set -e
cd "$(dirname "$0")/.."

#Paso 0, revisión de que ./data_machines esté montado en el nodo, porque scan y hardening lo necesitan
if ! minikube ssh -- test -d /data_machines/machine_1; then
  echo "ERROR: falta /data_machines en el nodo. En otra terminal ejecuta: make mount_data"
  exit 1
fi

#Paso 1, Secrets creados con kubectl create secret generic
#Con --dry-run=client -o yaml y kubectl apply no falla con already exists si se corre otra vez
kubectl create secret generic postgres-secret \
  --from-literal=POSTGRES_USER=c2_user \
  --from-literal=POSTGRES_PASSWORD=c2_password \
  --from-literal=POSTGRES_DB=c2_db \
  --dry-run=client -o yaml | kubectl apply -f -

#Paso 1b, certificados del mTLS, creados solo si no existen, y un Secret por identidad con las llaves
#tls.crt, tls.key y ca.crt, que cada Pod monta en /etc/ssl/certs/grpc
#Si se regeneran los certificados con bash certs.sh hay que reiniciar los Pods para que los lean
#kubectl rollout restart deploy/machines deploy/scan deploy/hardening deploy/api-rest deploy/audit deploy/nginx-gateway statefulset/kafka
if [ ! -f certs/ca.crt ]; then
  bash certs.sh
fi
for id in machines scan hardening nginx-gateway api-rest audit; do
  kubectl create secret generic "grpc-$id-secret" \
    --from-file=tls.crt="certs/$id.crt" \
    --from-file=tls.key="certs/$id.key" \
    --from-file=ca.crt=certs/ca.crt \
    --dry-run=client -o yaml | kubectl apply -f -
done
#El broker de Kafka es Java y lee la llave y el certificado de un solo PEM (keystore.pem)
kubectl create secret generic kafka-tls-secret \
  --from-file=keystore.pem=certs/kafka-keystore.pem \
  --from-file=ca.crt=certs/ca.crt \
  --dry-run=client -o yaml | kubectl apply -f -

#Paso 1c, archivos del laboratorio de VMs que scan y hardening montan en /etc/c2/lab
#Es un volumen proyectado opcional, así que si todavía no existen los Pods arrancan igual
kubectl apply -f k8s/lab.yaml
kubectl create configmap lab-inventory \
  --from-file=inventory.json=lab/inventory.json \
  --from-file=signatures.json=lab/signatures.json \
  --dry-run=client -o yaml | kubectl apply -f -
if [ -f lab/keys/c2_lab_ed25519 ] && [ -f lab/hostkeys.txt ]; then
  kubectl create secret generic lab-ssh-secret \
    --from-file=id_ed25519=lab/keys/c2_lab_ed25519 \
    --from-file=hostkeys.txt=lab/hostkeys.txt \
    --dry-run=client -o yaml | kubectl apply -f -
else
  echo "AVISO: faltan lab/keys/c2_lab_ed25519 o lab/hostkeys.txt (Fase 0 del plan): scan y hardening no podrán entrar a las VMs."
fi

#Función restart_if_changed con un recurso y sus archivos
#Nginx, los servicios Go, Kafka, el Collector, Prometheus, Loki y Grafana leen su configuración y
#sus certificados solo al arrancar, y si esos archivos cambian kubectl apply no reinicia los Pods
#porque el Deployment es igual, así que seguirían con la configuración anterior
#Esta función guarda una huella (hash) de los archivos como anotación del Pod, y si la huella
#cambia Kubernetes ve un Pod distinto y los reemplaza uno por uno (rolling update)
restart_if_changed() {
  local resource=$1; shift
  local hash
  hash=$(cat "$@" | sha256sum | cut -c1-16)
  kubectl patch "$resource" --type merge \
    -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"c2/config-hash\":\"$hash\"}}}}}"
}

#Paso 2, datos y mensajería
kubectl apply -f k8s/postgres.yaml
kubectl apply -f k8s/kafka.yaml

#Paso 3, observabilidad con el Collector, Jaeger, Prometheus, Loki y Grafana
#Va antes que los servicios para que el Collector ya exista cuando empiecen a enviar datos
kubectl apply -f k8s/observability/

#Paso 4, backends gRPC con 3 réplicas cada uno y el consumidor audit
#No hace falta esperar a Postgres ni a Kafka porque sus initContainers esperan solos
kubectl apply -f k8s/machines.yaml -f k8s/scan.yaml -f k8s/hardening.yaml -f k8s/audit.yaml

#Paso 5, traductor REST, gateway y frontend
kubectl apply -f k8s/api-rest.yaml -f k8s/nginx-gateway.yaml -f k8s/frontend.yaml

#Paso 6, reinicio solo de lo que tenga configuración o certificados nuevos (ver restart_if_changed)
restart_if_changed statefulset/kafka certs/kafka.crt certs/ca.crt
#scan y hardening también se reinician si cambia algo del laboratorio, contando solo los archivos que existen
lab_files=$(ls k8s/lab.yaml lab/inventory.json lab/signatures.json lab/hostkeys.txt lab/keys/c2_lab_ed25519.pub 2>/dev/null || true)
for svc in machines scan hardening audit api-rest; do
  extra=""
  case "$svc" in
    scan|hardening) extra=$lab_files ;;
    machines) extra="k8s/lab.yaml lab/inventory.json" ;; #LAB_MODE y las filas de las VMs
  esac
  #$extra va sin comillas a propósito porque es una lista de rutas sin espacios
  restart_if_changed "deployment/$svc" "certs/$svc.crt" certs/ca.crt $extra
done
restart_if_changed deployment/nginx-gateway k8s/nginx-gateway.yaml certs/nginx-gateway.crt certs/ca.crt
for obs in otel-collector prometheus loki grafana; do
  restart_if_changed "deployment/$obs" "k8s/observability/$obs.yaml"
done

#Paso 7, espera a que todo esté listo
echo "Esperando a que los Pods estén listos (Kafka tarda ~30-60 s)..."
kubectl rollout status statefulset/postgres --timeout=300s
kubectl rollout status statefulset/kafka --timeout=300s
for d in otel-collector jaeger prometheus loki grafana machines scan hardening audit api-rest nginx-gateway frontend; do
  kubectl rollout status deployment/$d --timeout=300s
done

kubectl get deploy,rs,pods -o wide

cat <<'EOF'

Listo. Para abrir todo desde el navegador (en otra terminal; Ctrl+C lo cierra):
  make ports      (o: bash k8s/port-forward.sh)
    Dashboard   http://localhost:8080        Grafana     http://localhost:3000
    Jaeger      http://localhost:16686       Prometheus  http://localhost:9090
    REST :8000 y gRPC :9000 (grpcurl)
gRPC con mTLS (el puerto 9000 exige certificado de cliente):
  grpcurl -cacert certs/ca.crt -cert certs/grpcurl.crt -key certs/grpcurl.key \
    -import-path api -proto c2.proto localhost:9000 c2.MachinesService/ListMachines
Logs:
  kubectl logs -f -l app=nginx-gateway --prefix       (balanceo por réplica)
  kubectl logs -f deploy/audit                        (eventos de Kafka)
EOF
