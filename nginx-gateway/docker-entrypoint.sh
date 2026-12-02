#!/bin/sh
set -e

CONSUL_ADDR="${CONSUL_HTTP_ADDR:-consul:8500}"

#Generación de nginx.conf una vez antes de arrancar Nginx
consul-template \
  -consul-addr "${CONSUL_ADDR}" \
  -template "/etc/consul-templates/nginx.conf.ctmpl:/etc/nginx/nginx.conf" \
  -once

#Nginx arranca en segundo plano y consul-template queda como proceso principal
nginx -g 'daemon off;' &

#consul-template vigila Consul, regenera /etc/nginx/nginx.conf cuando cambian las réplicas y ejecuta
#nginx -s reload, que recarga la configuración sin cortar las conexiones en curso
exec consul-template \
  -consul-addr "${CONSUL_ADDR}" \
  -template "/etc/consul-templates/nginx.conf.ctmpl:/etc/nginx/nginx.conf:nginx -s reload"
