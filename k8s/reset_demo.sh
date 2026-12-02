#!/usr/bin/env bash
#Regreso de la demo a su estado inicial, para correrlo antes de presentar
#Paso 1, data_machines/machine_2/config.json vuelve a la configuración insegura (antivirus Disabled,
#firewall Inactive, root por SSH Enabled y actualizaciones Disabled) para que el hardening tenga
#algo que corregir
#Paso 2, la tabla machines vuelve a hardening FAIL, sin datos confidenciales y sin bloquear
#Se hace directo en Postgres con kubectl exec y psql porque es una tarea de administración, y así
#no depende del port-forward ni de los certificados, aunque en la demo normal solo el servicio
#machines toca la base de datos
#Paso 3, solo con LAB_MODE en vms (ConfigMap lab-config) se llama a POST /api/lab/reset, el mismo
#botón Reiniciar laboratorio del dashboard, que deja groso1 y groso2 en su escenario inicial y sus
#filas en FAIL 0/9 con eventos LabReset, y necesita make ports (REST en el puerto 8000)
#Modo de uso con make reset_demo y el cluster arriba
#El montaje de data_machines no es necesario para el paso 1 porque se escribe en la carpeta del
#host, que es la que comparte el montaje
set -euo pipefail
cd "$(dirname "$0")/.."

cat > data_machines/machine_2/config.json <<'EOF'
{
  "machine_id": "machine_2",
  "os": "Fedora 44",
  "antivirus": "Disabled",
  "firewall": "Inactive",
  "ssh_root_login": "Enabled",
  "auto_update": "Disabled"
}
EOF
echo "machine_2/config.json -> configuración insegura"

kubectl exec postgres-0 -- sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "UPDATE machines SET hardening_status = '"'"'FAIL'"'"', has_confidential_data = false, is_blocked = false; SELECT * FROM machines ORDER BY id;"'

#Paso 3, laboratorio de VMs, solo en modo vms
if [ "$(kubectl get configmap lab-config -o jsonpath='{.data.LAB_MODE}' 2>/dev/null)" = "vms" ]; then
  echo "LAB_MODE=vms -> POST http://localhost:8000/api/lab/reset (groso1 y groso2 al escenario inicial)"
  if ! curl -fsS --max-time 60 -X POST http://localhost:8000/api/lab/reset; then
    echo >&2
    echo "AVISO: no se pudo reiniciar el laboratorio (¿está corriendo make ports? ¿están encendidas las VMs?)." >&2
    exit 1
  fi
  echo
fi
