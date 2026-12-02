#!/usr/bin/env bash
#Liberación del aislamiento de red que puso isolate.sh (cadenas que empiezan con C2_ISOLATE)
#No restaura los archivos de la cuarentena, que se quedan como evidencia en /var/quarantine/c2
#Es idempotente, si la VM no estaba aislada no hace nada
set -uo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

[[ $EUID -eq 0 ]] || {
	echo "release.sh: se necesita root" >&2
	exit 2
}

remove() { #Argumentos comando, cadena base y cadena C2
	command -v "$1" >/dev/null || return 0
	while "$1" -C "$2" -j "$3" 2>/dev/null; do "$1" -D "$2" -j "$3"; done
	"$1" -F "$3" 2>/dev/null
	"$1" -X "$3" 2>/dev/null
	return 0
}

remove iptables INPUT C2_ISOLATE
remove iptables OUTPUT C2_ISOLATE_OUT
remove ip6tables INPUT C2_ISOLATE6
remove ip6tables OUTPUT C2_ISOLATE6_OUT

#Comprobación final, si alguna cadena sigue existiendo se reporta como error
if iptables -n -L C2_ISOLATE >/dev/null 2>&1 || iptables -n -L C2_ISOLATE_OUT >/dev/null 2>&1; then
	echo "release.sh: no se pudo quitar el aislamiento" >&2
	exit 1
fi
echo "RELEASED"
