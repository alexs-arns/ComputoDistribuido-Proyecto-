#!/usr/bin/env bash
#Reinicio profundo del laboratorio, que restaura el snapshot de Groso1 y Groso2 con VBoxManage en el
#equipo anfitrión, fuera de Kubernetes, y luego alinea la base de datos con el reinicio normal
#
#Modo de uso
#bash lab/vbox/deep_reset.sh [snapshot]        (por defecto 01-escenario)
#LAB_VMS="groso1 groso2" API=http://localhost:8000/api bash lab/vbox/deep_reset.sh
#Requiere VBoxManage en el PATH y, para el último paso, el port-forward de make ports (REST en el puerto 8000)
#El snapshot 01-escenario se toma una vez, en vivo, después del primer reinicio exitoso
#VBoxManage snapshot groso1 take 01-escenario --live   (igual para groso2)
set -euo pipefail

SNAP="${1:-01-escenario}"
read -r -a VMS <<<"${LAB_VMS:-groso1 groso2}" #Nombres exactos de VBoxManage list vms, que en este laboratorio van en minúsculas
API="${API:-http://localhost:8000/api}"

vm_state() { VBoxManage showvminfo "$1" --machinereadable | sed -n 's/^VMState="\(.*\)"$/\1/p'; }

for vm in "${VMS[@]}"; do
	echo "== $vm: apagando"
	VBoxManage controlvm "$vm" poweroff >/dev/null 2>&1 || true #Si ya estaba apagada se sigue
	for _ in $(seq 1 30); do
		case "$(vm_state "$vm")" in poweroff | aborted | saved) break ;; esac
		sleep 1
	done
	sleep 2 #VirtualBox tarda un poco en soltar el candado de la sesión
	echo "== $vm: restaurando $SNAP"
	VBoxManage snapshot "$vm" restore "$SNAP"
	echo "== $vm: arrancando (headless)"
	VBoxManage startvm "$vm" --type headless
done

echo "== Alineando la BD con POST $API/lab/reset"
sleep 5
if curl -fsS -X POST "$API/lab/reset"; then
	echo
	echo "Listo: VMs restauradas y BD en su estado inicial."
else
	echo "AVISO: no se pudo llamar a $API/lab/reset (¿está corriendo make ports?). Las VMs sí se restauraron." >&2
	exit 1
fi
