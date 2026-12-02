#!/usr/bin/env bash
#Aislamiento de red de la VM al estilo de un EDR, con management_ip como argumento
#Solo deja pasar el loopback y el SSH de gestión que llega desde el bastión (management_ip), así la
#plataforma puede seguir entrando para remediar o liberar, y todo lo demás se descarta con DROP,
#tanto la red interna como internet
#
#Usa cadenas propias que empiezan con C2_ISOLATE al inicio de INPUT y OUTPUT, independientes de ufw
#Es idempotente, porque si ya estaba aislada reconstruye las cadenas y las vuelve a poner al frente
#No es persistente, un reinicio de la VM o un snapshot la quitan
set -euo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

MGMT_IP="${1:-}"
[[ "$MGMT_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || {
	echo "isolate.sh: management_ip inválida: '$MGMT_IP'" >&2
	exit 2
}
[[ $EUID -eq 0 ]] || {
	echo "isolate.sh: se necesita root" >&2
	exit 2
}
command -v iptables >/dev/null || {
	echo "isolate.sh: falta iptables" >&2
	exit 1
}

new_chain() { "$1" -N "$2" 2>/dev/null || "$1" -F "$2"; } #Crea o vacía la cadena
to_front() {                                               #Argumentos comando, cadena base y cadena C2
	while "$1" -C "$2" -j "$3" 2>/dev/null; do "$1" -D "$2" -j "$3"; done
	"$1" -I "$2" 1 -j "$3"
}

#IPv4 con los permisos primero y el DROP al final, así nunca hay un momento con DROP antes del permiso
new_chain iptables C2_ISOLATE
iptables -A C2_ISOLATE -i lo -j ACCEPT
iptables -A C2_ISOLATE -p tcp -s "$MGMT_IP" --dport 22 -j ACCEPT
iptables -A C2_ISOLATE -j DROP

new_chain iptables C2_ISOLATE_OUT
iptables -A C2_ISOLATE_OUT -o lo -j ACCEPT
iptables -A C2_ISOLATE_OUT -p tcp -d "$MGMT_IP" --sport 22 -j ACCEPT
iptables -A C2_ISOLATE_OUT -j DROP

to_front iptables INPUT C2_ISOLATE
to_front iptables OUTPUT C2_ISOLATE_OUT

#IPv6 solo deja el loopback, porque la gestión es por IPv4
if command -v ip6tables >/dev/null; then
	new_chain ip6tables C2_ISOLATE6
	ip6tables -A C2_ISOLATE6 -i lo -j ACCEPT
	ip6tables -A C2_ISOLATE6 -j DROP
	new_chain ip6tables C2_ISOLATE6_OUT
	ip6tables -A C2_ISOLATE6_OUT -o lo -j ACCEPT
	ip6tables -A C2_ISOLATE6_OUT -j DROP
	to_front ip6tables INPUT C2_ISOLATE6
	to_front ip6tables OUTPUT C2_ISOLATE6_OUT
fi

echo "ISOLATED|$MGMT_IP"
