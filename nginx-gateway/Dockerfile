#Se toma el binario de consul-template de la imagen oficial de HashiCorp, que es un binario de Go
#estático y por eso funciona copiado dentro de la imagen de Nginx
FROM hashicorp/consul-template:alpine AS consul-template

FROM nginx:alpine
COPY --from=consul-template /bin/consul-template /usr/local/bin/consul-template
COPY templates/nginx.conf.ctmpl /etc/consul-templates/nginx.conf.ctmpl
COPY docker-entrypoint.sh /docker-entrypoint.sh
#sed quita posibles finales de línea de Windows (CRLF) que romperían el script
RUN sed -i 's/\r$//' /docker-entrypoint.sh && chmod +x /docker-entrypoint.sh
EXPOSE 8000 9000
ENTRYPOINT ["/docker-entrypoint.sh"]
