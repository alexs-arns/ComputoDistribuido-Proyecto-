#!/usr/bin/env bash
#Apertura de todos los port-forward de la demo a la vez, que se cierran todos con Ctrl+C
#Cada uno corre en un ciclo, así que si kubectl port-forward se cae, por ejemplo después de una
#prueba negativa de mTLS o al reiniciarse el Pod, se vuelve a abrir solo en 1 s
#
#Puertos locales, dashboard en 8080, REST en 8000, gRPC para grpcurl en 9000, Grafana en 3000,
#Jaeger en 16686 y Prometheus en 9090

forward() {
  while true; do
    kubectl port-forward "$@" > /dev/null 2>&1
    sleep 1
  done
}

#Al salir con Ctrl+C se terminan todos los procesos que abrió este script
trap 'trap - EXIT; kill 0' INT TERM EXIT

forward svc/nginx-gateway 8000:8000 9000:9000 &
forward svc/frontend 8080:80 &
forward svc/grafana 3000:3000 &
forward svc/jaeger 16686:16686 &
forward svc/prometheus 9090:9090 &

cat <<'EOF'
Port-forward abiertos (Ctrl+C para cerrarlos):
  Dashboard   http://localhost:8080
  Grafana     http://localhost:3000    (dashboard "C2 - Microservicios")
  Jaeger      http://localhost:16686
  Prometheus  http://localhost:9090
  REST        http://localhost:8000/api/machines
  gRPC        localhost:9000  (grpcurl con -cacert/-cert/-key, ver README.md)
EOF
wait
