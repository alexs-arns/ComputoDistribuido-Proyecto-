#!/usr/bin/env bash
#Tráfico continuo contra el dashboard para la demo, que pasa por REST, api-rest, gRPC, los backends y Kafka
#Así el dashboard de Grafana tiene datos y, al borrar un Pod, se ve que las peticiones siguen respondiendo
#Cada segundo imprime cuántas respondieron con cada código HTTP, y se detiene con Ctrl+C
#Necesita los port-forward abiertos con make ports
URLS=(
  "GET  http://localhost:8000/api/machines"
  "POST http://localhost:8000/api/scan/dlp/machine_3"
  "POST http://localhost:8000/api/scan/malware/machine_2"
  "GET  http://localhost:8000/api/machines/machine_1"
)
#En modo vms machine_1 a machine_3 no existen y darían 404, así que se escanea groso2, que no tiene
#nada que contener, porque escanear el malware de groso1 la aislaría a mitad de la demo
if [ "$(kubectl get configmap lab-config -o jsonpath='{.data.LAB_MODE}' 2>/dev/null)" = "vms" ]; then
  URLS=(
    "GET  http://localhost:8000/api/machines"
    "POST http://localhost:8000/api/scan/dlp/groso2"
    "POST http://localhost:8000/api/scan/malware/groso2"
    "GET  http://localhost:8000/api/machines/groso1"
  )
  echo "LAB_MODE=vms: los escaneos van a groso2 por SSH."
fi

echo "Generando tráfico (4 peticiones cada ~0.25 s). Ctrl+C para detener."
while true; do
  declare -A codes=()
  end=$((SECONDS + 1))
  while [ $SECONDS -lt $end ]; do
    for u in "${URLS[@]}"; do
      read -r method url <<< "$u"
      code=$(curl -s -o /dev/null -m 5 -w '%{http_code}' -X "$method" "$url")
      codes[$code]=$(( ${codes[$code]:-0} + 1 ))
    done
    sleep 0.25
  done
  line="$(date +%H:%M:%S) "
  for c in "${!codes[@]}"; do line+=" HTTP $c: ${codes[$c]}"; done
  echo "$line"
  unset codes
done
