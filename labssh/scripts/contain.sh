#!/usr/bin/env bash
#Cuarentena de los archivos que detectó el escaneo de malware, con el event_id como argumento
#
#stdin trae registros separados por NUL, cada uno con el sha256 y la ruta (labssh.EncodeContainInput)
#Las rutas llegan por stdin y nunca se interpretan como comandos
#Por cada archivo se comprueba que siga siendo un archivo normal y que el hash coincida, se mueve a
#/var/quarantine/c2/<event_id>/ con permisos 000 y se anota en manifest.txt
#Se mueve en lugar de borrarse para conservar la evidencia
#
#La salida trae una línea por archivo, QUARANTINED con la ruta o SKIP con la ruta y el motivo
#Es idempotente, porque si el evento llega repetido (Kafka entrega al menos una vez) el archivo ya
#no existe y se reporta como SKIP
set -uo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

EVENT_ID="${1:-}"
[[ "$EVENT_ID" =~ ^[A-Za-z0-9-]{1,64}$ ]] || {
	echo "contain.sh: event_id inválido: '$EVENT_ID'" >&2
	exit 2
}
[[ $EUID -eq 0 ]] || {
	echo "contain.sh: se necesita root" >&2
	exit 2
}

DEST="/var/quarantine/c2/$EVENT_ID"
install -d -m 0700 /var/quarantine /var/quarantine/c2 "$DEST" || exit 1

while IFS= read -r -d '' rec; do
	want="${rec%% *}"
	f="${rec#* }"
	if [[ ! "$want" =~ ^[0-9a-f]{64}$ || "$f" == "$rec" || "$f" != /* ]]; then
		echo "SKIP|?|registro inválido"
		continue
	fi
	if [[ -L "$f" || ! -f "$f" ]]; then
		echo "SKIP|$f|ya no existe o no es un archivo normal"
		continue
	fi
	got=$(sha256sum <"$f" 2>/dev/null)
	got="${got%% *}"
	if [[ "$got" != "$want" ]]; then
		echo "SKIP|$f|el hash ya no coincide"
		continue
	fi
	target="$DEST/$(date +%s%N)_$(basename -- "$f")"
	if mv -- "$f" "$target" && chmod 000 -- "$target"; then
		printf '%s\t%s\t%s\n' "$(date -Is)" "$want" "$f" >>"$DEST/manifest.txt"
		chmod 600 "$DEST/manifest.txt"
		echo "QUARANTINED|$f"
	else
		echo "SKIP|$f|no se pudo mover"
	fi
done
exit 0
