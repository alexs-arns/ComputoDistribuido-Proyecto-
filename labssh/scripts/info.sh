#!/usr/bin/env bash
#Datos básicos de la VM para CheckLab (labssh.CheckAll), con una línea por dato en formato clave y valor
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
printf 'hostname=%s\n' "$(hostname)"
printf 'kernel=%s\n' "$(uname -r)"
printf 'uptime=%s\n' "$(uptime -p 2>/dev/null)"
