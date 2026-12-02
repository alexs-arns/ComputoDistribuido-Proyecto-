generate_proto_code:
	protoc -I=api --go_out=. c2.proto

generate_proto_code_grpc:
	protoc -I=api --go_out=. --go-grpc_out=. c2.proto

#--------------------- Kubernetes (Minikube) ---------------------
#minikube image build construye la imagen dentro de Minikube, así los Pods la encuentran sin un
#registro (imagePullPolicy Never en los manifiestos)
#Los servicios Go se construyen desde la raíz porque necesitan go.mod, proto_gen/ y common/
#Después de reconstruir una imagen se reinicia con kubectl rollout restart deploy/<servicio>

build_machines:
	minikube image build -t c2-machines:latest -f service_machines/Dockerfile .

build_scan:
	minikube image build -t c2-scan:latest -f service_scan/Dockerfile .

build_hardening:
	minikube image build -t c2-hardening:latest -f service_hardening/Dockerfile .

build_audit:
	minikube image build -t c2-audit:latest -f service_audit/Dockerfile .

build_api_rest:
	minikube image build -t c2-api-rest:latest -f api_rest/Dockerfile .

build_frontend:
	minikube image build -t c2-frontend:latest frontend

build_all: build_machines build_scan build_hardening build_audit build_api_rest build_frontend

#Comparte ./data_machines con el nodo de Minikube, donde scan y hardening lo montan como /app/data
#Se queda corriendo, así que se deja abierto en otra terminal mientras se usa el cluster
mount_data:
	minikube mount "$(CURDIR)/data_machines:/data_machines"

#Generación de la CA y de un certificado por identidad en certs/ para el mTLS
#make deploy lo ejecuta solo si certs/ todavía no existe
certs:
	bash certs.sh

#Creación de los Secrets y aplicación de los manifiestos en orden (ver k8s/kubernetes_flow.sh)
deploy:
	bash k8s/kubernetes_flow.sh

#Apertura de todos los port-forward (dashboard, REST, gRPC, Grafana, Jaeger y Prometheus), que se cierran con Ctrl+C
ports:
	bash k8s/port-forward.sh

#Cambio de LAB_MODE en el cluster sin tocar k8s/lab.yaml, y el próximo make deploy vuelve a lo que diga el archivo
#Se reinician los 3 servicios que leen la variable al arrancar
#Para trabajar sin VMs se usa make lab_folders, con make mount_data corriendo antes
lab_folders:
	kubectl patch configmap lab-config --type merge -p '{"data":{"LAB_MODE":"folders"}}'
	kubectl rollout restart deploy/scan deploy/hardening deploy/machines
	kubectl rollout status deploy/scan && kubectl rollout status deploy/hardening && kubectl rollout status deploy/machines

lab_vms:
	kubectl patch configmap lab-config --type merge -p '{"data":{"LAB_MODE":"vms"}}'
	kubectl rollout restart deploy/scan deploy/hardening deploy/machines
	kubectl rollout status deploy/scan && kubectl rollout status deploy/hardening && kubectl rollout status deploy/machines

#Tráfico continuo para la demo, que imprime los códigos HTTP por segundo y se detiene con Ctrl+C
load:
	bash k8s/load.sh

#Regreso de la demo a su estado inicial, con machine_2 insegura y la base en FAIL y sin bloqueos (ver k8s/reset_demo.sh)
reset_demo:
	bash k8s/reset_demo.sh

#Restauración del snapshot 01-escenario de Groso1 y Groso2 y alineación de la base de datos
#Ver lab/vbox/deep_reset.sh, que necesita VBoxManage y make ports corriendo
deep_reset:
	bash lab/vbox/deep_reset.sh
