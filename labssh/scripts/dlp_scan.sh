#!/usr/bin/env bash
#Búsqueda de números con forma de tarjeta Visa en los archivos de texto de las rutas recibidas
#
#Las rutas son los scan_paths del inventario, tokens fijos que nunca vienen del navegador
#La salida trae una línea por coincidencia con la ruta y la coincidencia, separadas por NUL con grep -Z
#La validación Luhn y el enmascarado los hace Go (labssh.ParseDLP), así los números completos no se
#guardan en la respuesta ni en los logs
set -uo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

paths=()
for p in "$@"; do
	[[ -e "$p" ]] && paths+=("$p")
done
((${#paths[@]})) || exit 0

grep -rIHoZE --exclude-dir=quarantine \
	'4[0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}' -- "${paths[@]}" 2>/dev/null | head -n 1000
exit 0
