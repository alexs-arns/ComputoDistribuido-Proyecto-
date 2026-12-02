#!/usr/bin/env bash
#Los 9 controles de hardening del laboratorio, inspirados en CIS Ubuntu 24.04 Nivel 1
#
#Modos de uso dentro de la VM, como root
#controls.sh check [management_ip] imprime una línea por control con el ID, PASS o FAIL y el detalle
#controls.sh apply <management_ip> corrige los 9 controles de forma idempotente
#controls.sh reset <management_ip> <scenario> deja el estado inseguro del escenario dlp-malware o clean
#
#La plataforma lo ejecuta por SSH desde labssh.Run de esta forma
#flock -w 30 /run/c2-lab.lock bash -c '<este archivo>' c2 <modo> <args...>
#Para probarlo a mano desde la raíz del proyecto
#ssh -F lab/ssh_config groso2 'bash -s -- check' < labssh/scripts/controls.sh
#
#Cada control tiene sus funciones juntas (<id>_check, <id>_apply y <id>_reset) para que no se desincronicen
#Los tres controles SSH comparten un solo drop-in, así que su apply y su reset son comunes (ssh_apply y ssh_reset)

set -uo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

MODE="${1:-}"
MGMT_IP="${2:-}"
SCENARIO="${3:-}"

#---------- Archivos que maneja la plataforma ----------
SSH_DROPIN_DIR=/etc/ssh/sshd_config.d
SSH_HARD="$SSH_DROPIN_DIR/01-c2-hardening.conf" #Prefijo 01 porque en sshd gana el primer valor leído
SSH_LAB="$SSH_DROPIN_DIR/01-c2-lab.conf"        #Escenario inseguro, también presente desde la preparación inicial de la VM
SYSCTL_HARD=/etc/sysctl.d/60-c2-hardening.conf
AUTO_UPG=/etc/apt/apt.conf.d/20auto-upgrades
SHARE_UNIT_DIR=/usr/local/lib/systemd/system #Fuera de /etc para que systemctl mask funcione
SHARE_UNIT=c2-legacy-share.service
SHARE_DIR=/srv/compartido
QUAR_DIR=/var/quarantine/c2
DLP_FILE=/srv/finanzas/clientes.csv
SAMPLE_DIR=/var/tmp/c2-demo
SAMPLE_FILE="$SAMPLE_DIR/actualizacion.bin"

die() { echo "controls.sh: $*" >&2; exit 2; }
out() { printf '%s|%s|%s\n' "$1" "$2" "$3"; }
valid_ip() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }

#Escritura atómica de stdin en una ruta, con argumentos ruta y modo
write_file() {
	local tmp="$1.c2tmp"
	cat >"$tmp" && chmod "$2" "$tmp" && mv -f "$tmp" "$1"
}

#---------- Aislamiento, creado por isolate.sh, que aquí solo se mueve al frente o se quita ----------
ipt_to_front() { #Argumentos comando iptables o ip6tables, cadena base y cadena C2
	"$1" -n -L "$3" >/dev/null 2>&1 || return 0
	while "$1" -C "$2" -j "$3" 2>/dev/null; do "$1" -D "$2" -j "$3"; done
	"$1" -I "$2" 1 -j "$3"
}
ipt_remove() { #Argumentos comando iptables o ip6tables, cadena base y cadena C2
	command -v "$1" >/dev/null || return 0
	while "$1" -C "$2" -j "$3" 2>/dev/null; do "$1" -D "$2" -j "$3"; done
	"$1" -F "$3" 2>/dev/null
	"$1" -X "$3" 2>/dev/null
	return 0
}
isolation_to_front() {
	ipt_to_front iptables INPUT C2_ISOLATE
	ipt_to_front iptables OUTPUT C2_ISOLATE_OUT
	if command -v ip6tables >/dev/null; then
		ipt_to_front ip6tables INPUT C2_ISOLATE6
		ipt_to_front ip6tables OUTPUT C2_ISOLATE6_OUT
	fi
	return 0
}
isolation_remove() {
	ipt_remove iptables INPUT C2_ISOLATE
	ipt_remove iptables OUTPUT C2_ISOLATE_OUT
	ipt_remove ip6tables INPUT C2_ISOLATE6
	ipt_remove ip6tables OUTPUT C2_ISOLATE6_OUT
}

#-------------------- SSH-01, SSH-02 y SSH-03 --------------------
ensure_privsep() { [[ -d /run/sshd ]] || install -d -m 0755 /run/sshd; }
sshd_val() { ensure_privsep; sshd -T 2>/dev/null | awk -v k="$1" '$1==k {print $2; exit}'; }

ssh01_check() {
	local v
	v=$(sshd_val permitrootlogin)
	case "$v" in
	without-password | prohibit-password | no) out SSH-01 PASS "PermitRootLogin $v" ;;
	"") out SSH-01 FAIL "no se pudo leer la configuración de sshd (sshd -T)" ;;
	*) out SSH-01 FAIL "PermitRootLogin $v: root puede entrar con contraseña" ;;
	esac
}

ssh02_check() {
	local v
	v=$(sshd_val passwordauthentication)
	if [[ "$v" == no ]]; then
		out SSH-02 PASS "PasswordAuthentication no"
	else
		out SSH-02 FAIL "PasswordAuthentication ${v:-desconocido}"
	fi
}

ssh03_check() {
	local tries grace x11 bad=()
	tries=$(sshd_val maxauthtries)
	grace=$(sshd_val logingracetime)
	x11=$(sshd_val x11forwarding)
	{ [[ "$tries" =~ ^[0-9]+$ ]] && ((tries <= 4)); } || bad+=("MaxAuthTries=${tries:-?}")
	{ [[ "$grace" =~ ^[0-9]+$ ]] && ((grace > 0 && grace <= 60)); } || bad+=("LoginGraceTime=${grace:-?}")
	[[ "$x11" == no ]] || bad+=("X11Forwarding=${x11:-?}")
	if ((${#bad[@]} == 0)); then
		out SSH-03 PASS "MaxAuthTries=$tries LoginGraceTime=$grace X11Forwarding=no"
	else
		out SSH-03 FAIL "${bad[*]}"
	fi
}

ssh_reload() {
	systemctl reload ssh 2>/dev/null || systemctl restart ssh 2>/dev/null || true
}

#Escritura de stdin en el drop-in que queda y borrado del otro, con validación por sshd -t
#Si la validación falla los archivos quedan como estaban, y la sesión SSH actual sobrevive al reload
ssh_swap() {
	local keep="$1" drop="$2" backup errf
	ensure_privsep
	install -d -m 0755 "$SSH_DROPIN_DIR"
	backup=$(mktemp -d)
	errf=$(mktemp)
	cp -a "$SSH_HARD" "$SSH_LAB" "$backup/" 2>/dev/null
	if ! write_file "$keep" 0600; then
		rm -rf "$backup" "$errf"
		return 1
	fi
	rm -f "$drop"
	if ! sshd -t 2>"$errf"; then
		rm -f "$SSH_HARD" "$SSH_LAB"
		cp -a "$backup/." "$SSH_DROPIN_DIR/" 2>/dev/null
		echo "sshd -t falló; se restauró la configuración anterior: $(tr '\n' ' ' <"$errf")" >&2
		rm -rf "$backup" "$errf"
		return 1
	fi
	rm -rf "$backup" "$errf"
	ssh_reload
}

ssh_apply() {
	ssh_swap "$SSH_HARD" "$SSH_LAB" <<'EOF'
#Archivo escrito por la plataforma C2 para los controles SSH-01, SSH-02 y SSH-03, no se edita a mano
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
EOF
}

ssh_reset() {
	ssh_swap "$SSH_LAB" "$SSH_HARD" <<'EOF'
#Escenario inseguro del laboratorio C2, escrito por controls.sh reset
PermitRootLogin yes
PasswordAuthentication yes
MaxAuthTries 10
X11Forwarding yes
EOF
}

#-------------------- FW-01, firewall con deny por defecto --------------------
fw01_check() {
	local st
	if ! command -v ufw >/dev/null; then
		out FW-01 FAIL "ufw no está instalado"
		return
	fi
	st=$(ufw status verbose 2>/dev/null)
	if ! grep -q '^Status: active' <<<"$st"; then
		out FW-01 FAIL "ufw inactivo"
	elif ! grep -q 'deny (incoming)' <<<"$st"; then
		out FW-01 FAIL "ufw activo, pero sin deny entrante por defecto"
	else
		out FW-01 PASS "ufw activo con deny entrante por defecto"
	fi
}

fw01_apply() {
	command -v ufw >/dev/null || {
		echo "ufw no está instalado" >&2
		return 1
	}
	#La regla de gestión va antes de activar el firewall, o la plataforma se queda fuera
	ufw allow from "$MGMT_IP" to any port 22 proto tcp comment 'c2-gestion' >/dev/null || return 1
	ufw default deny incoming >/dev/null || return 1
	ufw default allow outgoing >/dev/null || return 1
	ufw --force enable >/dev/null || return 1
	isolation_to_front #Si la VM estaba aislada, el aislamiento sigue siendo lo primero que se evalúa
}

fw01_reset() {
	command -v ufw >/dev/null || return 0
	ufw --force reset >/dev/null 2>&1
	ufw --force disable >/dev/null 2>&1
	rm -f /etc/ufw/*.rules.[0-9]* 2>/dev/null #Respaldos que deja ufw reset en cada reinicio
	return 0
}

#-------------------- SVC-01, sin servicios innecesarios --------------------
svc01_check() {
	local en listening
	en=$(systemctl is-enabled "$SHARE_UNIT" 2>/dev/null)
	en=${en:-no-existe}
	listening=$(ss -Hltn 'sport = :8080' 2>/dev/null)
	if [[ "$en" != enabled && -z "$listening" ]]; then
		out SVC-01 PASS "c2-legacy-share: $en; nada escucha en :8080"
	elif [[ -n "$listening" ]]; then
		out SVC-01 FAIL "c2-legacy-share: $en; puerto 8080 abierto"
	else
		out SVC-01 FAIL "c2-legacy-share: $en"
	fi
}

svc01_apply() {
	systemctl disable --now "$SHARE_UNIT" >/dev/null 2>&1
	systemctl mask "$SHARE_UNIT" >/dev/null 2>&1
	return 0
}

svc01_reset() {
	install -d -m 0755 "$SHARE_UNIT_DIR" "$SHARE_DIR"
	printf 'Carpeta compartida del equipo (servicio heredado, sin autenticacion).\n' >"$SHARE_DIR/LEEME.txt"
	printf 'equipo,ip\ngroso1,172.23.45.10\ngroso2,172.23.45.20\n' >"$SHARE_DIR/inventario_equipos.csv"
	write_file "$SHARE_UNIT_DIR/$SHARE_UNIT" 0644 <<EOF
[Unit]
Description=C2 lab: comparte $SHARE_DIR por HTTP sin autenticacion (inseguro a proposito)
After=network-online.target

[Service]
User=nobody
ExecStart=/usr/bin/python3 -m http.server 8080 --directory $SHARE_DIR
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
	systemctl unmask "$SHARE_UNIT" >/dev/null 2>&1
	systemctl daemon-reload >/dev/null 2>&1
	systemctl enable --now "$SHARE_UNIT" >/dev/null 2>&1
	return 0
}

#-------------------- KRN-01, parámetros de red del kernel --------------------
KRN_KEYS=(
	net.ipv4.conf.all.accept_redirects=0
	net.ipv4.conf.default.accept_redirects=0
	net.ipv4.conf.all.send_redirects=0
	net.ipv4.conf.default.send_redirects=0
	net.ipv4.conf.all.accept_source_route=0
	net.ipv4.conf.all.rp_filter=1
	net.ipv4.tcp_syncookies=1
	net.ipv4.conf.all.log_martians=1
)

krn01_check() {
	local kv k want got bad=()
	for kv in "${KRN_KEYS[@]}"; do
		k=${kv%=*}
		want=${kv#*=}
		got=$(sysctl -n "$k" 2>/dev/null)
		[[ "$got" == "$want" ]] || bad+=("${k#net.ipv4.}=${got:-?}")
	done
	if ((${#bad[@]} == 0)); then
		out KRN-01 PASS "${#KRN_KEYS[@]} parámetros de red correctos"
	else
		out KRN-01 FAIL "${bad[*]}"
	fi
}

krn01_apply() {
	{
		echo "#Archivo escrito por la plataforma C2 para el control KRN-01, no se edita a mano"
		printf '%s\n' "${KRN_KEYS[@]/=/ = }"
	} | write_file "$SYSCTL_HARD" 0644 || return 1
	sysctl -q -p "$SYSCTL_HARD" >/dev/null
}

krn01_reset() {
	rm -f "$SYSCTL_HARD"
	sysctl -q -w net.ipv4.conf.all.accept_redirects=1 net.ipv4.conf.default.accept_redirects=1 \
		net.ipv4.conf.all.send_redirects=1 net.ipv4.conf.default.send_redirects=1 \
		net.ipv4.conf.all.log_martians=0 >/dev/null 2>&1
	return 0
}

#-------------------- AUTH-01, caducidad de contraseñas --------------------
logindef() { awk -v k="$1" '$1==k {print $2; exit}' /etc/login.defs 2>/dev/null; }
set_logindef() { #Argumentos clave y valor
	if grep -qE "^[[:space:]]*$1[[:space:]]" /etc/login.defs; then
		sed -i -E "s/^[[:space:]]*$1[[:space:]].*/$1\t$2/" /etc/login.defs
	else
		printf '%s\t%s\n' "$1" "$2" >>/etc/login.defs
	fi
}

auth01_check() {
	local max min warn
	max=$(logindef PASS_MAX_DAYS)
	min=$(logindef PASS_MIN_DAYS)
	warn=$(logindef PASS_WARN_AGE)
	if [[ "$max" =~ ^[0-9]+$ && "$min" =~ ^[0-9]+$ && "$warn" =~ ^[0-9]+$ ]] &&
		((max <= 365 && min >= 1 && warn >= 7)); then
		out AUTH-01 PASS "PASS_MAX_DAYS=$max PASS_MIN_DAYS=$min PASS_WARN_AGE=$warn"
	else
		out AUTH-01 FAIL "PASS_MAX_DAYS=${max:-?} PASS_MIN_DAYS=${min:-?} PASS_WARN_AGE=${warn:-?}"
	fi
}

auth01_apply() { set_logindef PASS_MAX_DAYS 365 && set_logindef PASS_MIN_DAYS 1 && set_logindef PASS_WARN_AGE 7; }
auth01_reset() { set_logindef PASS_MAX_DAYS 99999 && set_logindef PASS_MIN_DAYS 0 && set_logindef PASS_WARN_AGE 7; }

#-------------------- UPD-01, actualizaciones automáticas --------------------
upd01_check() {
	if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
		out UPD-01 FAIL "falta el paquete unattended-upgrades"
	elif grep -qE '^[[:space:]]*APT::Periodic::Update-Package-Lists[[:space:]]+"1"' "$AUTO_UPG" 2>/dev/null &&
		grep -qE '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' "$AUTO_UPG" 2>/dev/null; then
		out UPD-01 PASS "actualizaciones automáticas de seguridad activas"
	else
		out UPD-01 FAIL "actualizaciones automáticas desactivadas"
	fi
}

upd01_write() {
	write_file "$AUTO_UPG" 0644 <<EOF
APT::Periodic::Update-Package-Lists "$1";
APT::Periodic::Unattended-Upgrade "$1";
EOF
}
upd01_apply() { upd01_write 1; }
upd01_reset() { upd01_write 0; }

#-------------------- FS-01, permisos de archivos sensibles --------------------
#Revisión de que la ruta sea de root y no tenga encendido ninguno de los bits prohibidos en octal
mode_ok() {
	local m
	m=$(stat -c '%a' "$1" 2>/dev/null) || return 1
	(((8#$m & 8#$2) == 0)) && [[ "$(stat -c '%u' "$1")" == 0 ]]
}

fs01_check() {
	local f bad=()
	for f in /etc/crontab /etc/ssh/sshd_config; do
		[[ -e "$f" ]] || continue
		mode_ok "$f" 077 || bad+=("$f=$(stat -c '%a' "$f")")
	done
	mode_ok /etc/shadow 027 || bad+=("/etc/shadow=$(stat -c '%a' /etc/shadow 2>/dev/null)")
	if ((${#bad[@]} == 0)); then
		out FS-01 PASS "crontab y sshd_config en 600, shadow en 640 o menos"
	else
		out FS-01 FAIL "${bad[*]}"
	fi
}

fs01_apply() {
	local f
	for f in /etc/crontab /etc/ssh/sshd_config; do
		[[ -e "$f" ]] || continue
		chown root:root "$f" && chmod 600 "$f" || return 1
	done
	chown root:shadow /etc/shadow 2>/dev/null || chown root:root /etc/shadow
	chmod u-x,g-wx,o-rwx /etc/shadow
}

fs01_reset() {
	local f
	for f in /etc/crontab /etc/ssh/sshd_config; do
		[[ -e "$f" ]] && chmod 644 "$f"
	done
	return 0
}

#-------------------- Escenario inicial con los archivos de la demo --------------------
#En dlp-malware (groso1) quedan datos con tarjetas de prueba públicas y una muestra inofensiva cuya
#firma SHA-256 está en lab/signatures.json
#En clean (groso2) no queda ningún archivo de la demo
scenario_reset() {
	rm -rf "$QUAR_DIR" "$SAMPLE_DIR" "$DLP_FILE"
	case "$SCENARIO" in
	dlp-malware)
		install -d -m 0755 "$(dirname "$DLP_FILE")" "$SAMPLE_DIR"
		cat >"$DLP_FILE" <<'EOF'
id,cliente,tarjeta,vence
1,Ana Torres,4111 1111 1111 1111,12/28
2,Luis Medina,4012-8888-8888-1881,03/27
3,Sofia Rios,4242424242424242,09/29
EOF
		#Bytes exactos, porque el hash de esta línea es el que va en lab/signatures.json
		printf 'C2-LAB MUESTRA DE PRUEBA: archivo inofensivo para la demo de deteccion por firma SHA-256.\n' >"$SAMPLE_FILE"
		chmod 0755 "$SAMPLE_FILE"
		;;
	clean) ;;
	esac
	return 0
}

#-------------------- Programa principal --------------------
CHECKS=(ssh01_check ssh02_check ssh03_check fw01_check svc01_check krn01_check auth01_check upd01_check fs01_check)

[[ $EUID -eq 0 ]] || die "se necesita root"

case "$MODE" in
check)
	for c in "${CHECKS[@]}"; do "$c"; done
	exit 0
	;;
apply)
	valid_ip "$MGMT_IP" || die "management_ip inválida: '$MGMT_IP'"
	ssh_apply || exit 1 #Si sshd no valida no se toca nada más
	rc=0
	for f in fw01_apply svc01_apply krn01_apply auth01_apply upd01_apply fs01_apply; do
		"$f" || {
			echo "controls.sh: falló $f" >&2
			rc=1
		}
	done
	exit "$rc"
	;;
reset)
	valid_ip "$MGMT_IP" || die "management_ip inválida: '$MGMT_IP'"
	case "$SCENARIO" in
	dlp-malware | clean) ;;
	*) die "escenario inválido: '$SCENARIO' (dlp-malware | clean)" ;;
	esac
	rc=0
	for f in isolation_remove ssh_reset fw01_reset svc01_reset krn01_reset auth01_reset upd01_reset fs01_reset scenario_reset; do
		"$f" || {
			echo "controls.sh: falló $f" >&2
			rc=1
		}
	done
	exit "$rc"
	;;
*)
	die "uso: controls.sh check [management_ip] | apply <management_ip> | reset <management_ip> <dlp-malware|clean>"
	;;
esac
