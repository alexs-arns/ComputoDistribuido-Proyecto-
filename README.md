# CyberSec Orchestrator: plataforma de ciberseguridad distribuida

Proyecto de **Cómputo Distribuido**. Desde un dashboard web se revisan y protegen máquinas de una red:

| Acción | Qué hace |
|---|---|
| Escaneo **DLP** | Busca números de tarjeta Visa válidos (algoritmo de Luhn) en los archivos de la máquina y la marca como "con datos confidenciales". Los números se muestran enmascarados (`4111 •••• •••• 1111`) |
| Escaneo de **malware** | Calcula el SHA-256 de cada archivo y lo compara con una lista de firmas. Si hay coincidencia, el archivo se pone en **cuarentena** y la máquina se **aísla de la red** de forma automática |
| **Hardening** | Revisa 9 controles de seguridad (SSH, firewall, servicios, kernel, contraseñas, actualizaciones y permisos), corrige los que fallan y muestra la tabla antes y después |
| **Liberar / Reiniciar laboratorio** | Quita el aislamiento de una máquina, o regresa todas las máquinas a su escenario inicial para repetir la demostración |

El sistema corre en un cluster de **Kubernetes** (Minikube) con microservicios en Go que se comunican por **gRPC** y **Apache Kafka**, todo con **mTLS**, y con **observabilidad** completa (logs, métricas y trazas con OpenTelemetry, Jaeger, Prometheus, Loki y Grafana).

Las máquinas pueden ser de dos tipos, según la variable `LAB_MODE` (`k8s/lab.yaml`):

| Modo | Máquinas | Cómo se trabaja con ellas |
|---|---|---|
| `vms` (por defecto) | Dos **VMs reales** de VirtualBox con Ubuntu 24.04: `groso1` y `groso2` | La plataforma entra por SSH a través de un bastión (`GrosoGW`) y ejecuta los escaneos, el hardening y la contención dentro de cada VM |
| `folders` | Tres máquinas simuladas como carpetas: `machine_1`, `machine_2` y `machine_3` (`data_machines/`) | Los escaneos leen los archivos de la carpeta y el hardening corrige un `config.json`. No necesita VirtualBox |

## Contenido

1. [Requisitos de la entrega y dónde se cumplen](#1-requisitos-de-la-entrega-y-dónde-se-cumplen)
2. [Arquitectura](#2-arquitectura): diagrama de componentes, componentes, flujos y laboratorio de VMs
3. [Documentación técnica](#3-documentación-técnica): contrato gRPC, API REST, Kafka, base de datos, mTLS, observabilidad y estructura del repositorio
4. [Cómo levantarlo](#4-cómo-levantarlo)
5. [Pruebas](#5-pruebas): réplicas, grpcurl, mTLS, Kafka, observabilidad y laboratorio
6. [Decisiones de diseño](#6-decisiones-de-diseño)
7. [Limitaciones conocidas](#7-limitaciones-conocidas)
8. [Solución de problemas](#8-solución-de-problemas)

---

## 1. Requisitos de la entrega y dónde se cumplen

| Requisito | Cómo se cumple | Dónde verlo |
|---|---|---|
| **Kubernetes:** 3 microservicios con 3 réplicas cada uno | `machines`, `scan` y `hardening`: un Deployment con `replicas: 3` cada uno. Cada Deployment crea un ReplicaSet que mantiene siempre los 3 Pods | `k8s/machines.yaml`, `k8s/scan.yaml`, `k8s/hardening.yaml`, [sección 5.1](#51-kubernetes-réplicas-y-tolerancia-a-fallos) |
| **Comunicación segura vía mTLS** | Toda la comunicación entre microservicios: gRPC, servicios ↔ Kafka y Nginx → api-rest. CA propia, un certificado por servicio y TLS 1.3. El servidor **exige** el certificado del cliente | `certs.sh`, `common/tls.go`, [sección 3.5](#35-seguridad-mtls), [secciones 5.2 y 5.3](#52-grpc-con-grpcurl-mtls) |
| **Observabilidad: logs, métricas y trazas** con OpenTelemetry, Jaeger, Prometheus y Grafana | OpenTelemetry en todos los servicios Go → OpenTelemetry Collector → **Jaeger** (trazas), **Prometheus** (métricas) y **Loki** (logs). **Grafana** muestra los tres, enlazados entre sí | `common/telemetry.go`, `k8s/observability/`, [sección 3.6](#36-observabilidad), [sección 5.5](#55-observabilidad) |
| **gRPC + protobuf** entre servicios y entre el balanceador y los servicios; pruebas con grpcurl | Contrato `api/c2.proto`. Nginx enruta cada llamada con `grpc_pass`. `scan` y `hardening` llaman a `machines` (`GetMachine`) a través del balanceador | `api/`, `proto_gen/`, [sección 3.1](#31-contrato-grpc-apic2proto), [sección 5.2](#52-grpc-con-grpcurl-mtls) |
| **Apache Kafka** con tópicos según los servicios | 4 tópicos con 3 particiones cada uno y 3 grupos de consumidores (fan-out entre grupos, reparto de particiones dentro de cada grupo) | `events/`, `kafkax/`, [sección 3.3](#33-mensajería-asíncrona-kafka), [sección 5.4](#54-kafka) |

---

## 2. Arquitectura

### 2.1 Diagrama de componentes

**Peticiones síncronas (REST y gRPC).** Todas las flechas entre componentes del cluster van con mTLS, salvo la del navegador.

```
                   ┌──────────────────────────── Cluster de Kubernetes (Minikube) ────────────────────────────┐
  Navegador ─:8080─┼─► frontend ×1 (dashboard HTML + JavaScript)                                                │
                   │                                                                                            │
  Navegador ─:8000─┼─► Service nginx-gateway ──► Nginx ×2 (API Gateway)                                         │
  grpcurl ───:9000─┼─►        (ClusterIP)          │                    │                                       │
                   │                     REST + mTLS                gRPC + mTLS, balanceo por llamada            │
                   │                               ▼                    ▼                                       │
                   │              api-rest ×2 (REST → gRPC)      ┌──────┼─────────────┐                          │
                   │                    │                        ▼      ▼             ▼                          │
                   │                    └─gRPC + mTLS─► Nginx  machines ×3   scan ×3   hardening ×3             │
                   │                                               │        │             │                     │
                   │                                               ▼        └─GetMachine──┴─► Nginx ─► machines │
                   │                                          PostgreSQL         (gRPC + mTLS)                   │
                   │                                         (StatefulSet)                                       │
                   └────────────────────────────────────────────────────────────────────────────────────────────┘
```

**Eventos asíncronos (Kafka con mTLS).** Los resultados de los escaneos y del hardening se publican como eventos. La llave de cada mensaje es el `machine_id`, así que los eventos de una misma máquina caen en la misma partición y se procesan en orden.

```
  scan ×3 ───────► scan.dlp.completed ─────────┐
                   scan.malware.completed ─────┤
  hardening ×3 ──► hardening.applied ──────────┤──►  Kafka (1 broker, KRaft, 3 particiones por tópico)
                   response.actions ───────────┘         │
                                                         ├─► grupo machines-service:    machines ×3   → actualiza PostgreSQL
                                                         ├─► grupo audit-service:       audit ×1      → registro de auditoría
                                                         └─► grupo remediation-service: hardening ×3  → contiene la VM
                                                                (solo scan.malware.completed)
```

**Observabilidad.**

```
  machines, scan, hardening,  ──OTLP (gRPC)──► OpenTelemetry Collector ─┬─► Jaeger      (trazas)
  api-rest y audit                                                      ├─► Prometheus  (métricas, scrape cada 10 s)
                                                                        └─► Loki        (logs)
                                                                                 ▲
                                                           Grafana ──────────────┘ (lee los tres, enlazados)
```

**Laboratorio de VMs** (modo `vms`).

```
  scan ×3 / hardening ×3 ──SSH (llave propia + huella fijada)──► host.minikube.internal:2222 (equipo anfitrión)
                                                                    │ reenvío NAT de VirtualBox
                                                                    ▼
                                    GrosoGW (bastión, 172.23.45.254) ──salto SSH──► groso1 (172.23.45.10)
                                    red interna lab-groso                     └───► groso2 (172.23.45.20)
                                    Kali (172.23.45.50): solo para comprobar los cambios "desde afuera"
```

### 2.2 Componentes

| Componente | Qué hace | Objeto de Kubernetes | Réplicas | Imagen |
|---|---|---|---|---|
| **machines** | Único dueño de la base de datos. Atiende `ListMachines` y `GetMachine` y actualiza la tabla al consumir los eventos de Kafka | Deployment + Service headless | **3** | `c2-machines:latest` |
| **scan** | Escaneos DLP y de malware. Publica el resultado en Kafka | Deployment + Service headless | **3** | `c2-scan:latest` |
| **hardening** | Aplica los 9 controles, revisa la conexión con las VMs, las reinicia y las libera. Sus réplicas también contienen las VMs con malware (grupo `remediation-service`) | Deployment + Service headless | **3** | `c2-hardening:latest` |
| api-rest | Traductor REST → gRPC para el navegador | Deployment + Service headless | 2 | `c2-api-rest:latest` |
| audit | Consumidor de Kafka que registra todos los eventos en su log | Deployment | 1 | `c2-audit:latest` |
| nginx-gateway | API Gateway: REST hacia api-rest y gRPC hacia los backends, con balanceo por llamada | Deployment + ConfigMap + Service | 2 | `nginx:1.30.5-alpine` |
| frontend | Dashboard (HTML + JavaScript servido por Nginx) | Deployment + Service | 1 | `c2-frontend:latest` |
| postgres | Base de datos | StatefulSet + disco (PVC) | 1 | `postgres:15.19-alpine` |
| kafka | Broker de mensajería (modo KRaft, sin Zookeeper) | StatefulSet + disco (PVC) | 1 | `apache/kafka:3.8.0` |
| otel-collector | Recibe la telemetría y la reparte | Deployment + ConfigMap | 1 | `otel/opentelemetry-collector-contrib:0.165.0` |
| jaeger | Trazas | Deployment | 1 | `jaegertracing/jaeger:2.20.0` |
| prometheus | Métricas | Deployment + ConfigMap | 1 | `prom/prometheus:v3.16.0` |
| loki | Logs | Deployment + ConfigMap | 1 | `grafana/loki:3.6.21` |
| grafana | Dashboards y exploración de los tres pilares | Deployment + ConfigMaps | 1 | `grafana/grafana:13.2.6` |

En total, **22 Pods**. Los servicios están escritos en Go 1.26 (gRPC v1.85, `segmentio/kafka-go` v0.4, OpenTelemetry Go v1.47, `golang.org/x/crypto/ssh`). Las imágenes `c2-*` se construyen dentro de Minikube (`make build_all`).

**Por qué Nginx en Kubernetes.** Un Service de Kubernetes reparte *conexiones*, y gRPC usa una sola conexión HTTP/2 para muchas llamadas. Nginx reparte **cada llamada** entre las réplicas. Cada Service de los backends es *headless*: su nombre DNS devuelve solo los Pods que pasan su `readinessProbe`, y Nginx vuelve a consultarlo cada 5 s (`server scan.default.svc.cluster.local:50051 resolve`).

### 2.3 Flujos principales

**Escaneo DLP** (síncrono + asíncrono):
1. El navegador llama `POST /api/scan/dlp/groso1` → Nginx → `api-rest`.
2. `api-rest` llama `ScanService/ScanDLP` por gRPC → Nginx → una réplica de `scan`.
3. `scan` valida la máquina con `GetMachine` (gRPC, a través de Nginx, hacia una réplica de `machines`).
4. `scan` busca los números dentro de la VM por SSH, los valida con Luhn y los enmascara.
5. `scan` publica `DLPScanCompleted` en `scan.dlp.completed` y responde al navegador.
6. La réplica de `machines` dueña de la partición actualiza PostgreSQL, y `audit` registra el evento.

**Detección de malware y contención** (coreografía por eventos):
1. `scan` calcula el SHA-256 de los archivos de la VM, encuentra una firma y publica `MalwareScanCompleted`.
2. La réplica de `hardening` dueña de la partición de esa máquina (grupo `remediation-service`) mueve el archivo a `/var/quarantine/c2/<event_id>/` y aísla la VM con iptables. Solo queda el SSH de gestión desde el bastión.
3. `hardening` publica `IncidentContained` en `response.actions`, y `machines` marca la máquina como bloqueada.
4. Todo ocurre en menos de un segundo, y el botón "Liberar" del dashboard regresa la VM a la red (`MachineReleased`).

`scan` no sabe cómo se contiene una VM: solo publica el hecho. Si la réplica de `hardening` dueña de la partición se cae, Kafka le pasa la partición a otra.

**Hardening:** `ApplyHardening` revisa los 9 controles, corrige los que fallan, vuelve a revisar y publica `HardeningApplied` con el puntaje (por ejemplo `0/9 → 9/9`). `machines` guarda el estado y el puntaje.

### 2.4 Laboratorio de VMs

- **Sin agente en las VMs** (como Ansible): cada operación abre SSH y ejecuta uno de los scripts de `labssh/scripts/`, que viajan embebidos en el binario de Go. Los datos variables viajan por `stdin`, nunca dentro del comando, y `flock` evita que dos operaciones sobre la misma VM se mezclen.
- **Seguridad del acceso:** llave ed25519 propia de la plataforma, huella de cada VM fijada en `lab/hostkeys.txt` (el equivalente SSH del mTLS) y la IP siempre sacada del inventario (`lab/inventory.json`), nunca de la petición.
- **Escenario inicial** (`controls.sh reset`): groso1 tiene un archivo con tarjetas de prueba y una muestra inofensiva cuya firma está en `lab/signatures.json`; groso2 no tiene archivos de la demo. Las dos empiezan con los 9 controles fallando.

| Control | Qué revisa |
|---|---|
| SSH-01 | Root solo con llave |
| SSH-02 | Sin contraseñas por SSH |
| SSH-03 | Sesión SSH acotada (intentos, tiempo de login, X11) |
| FW-01 | Firewall (ufw) con deny por defecto y SSH solo desde el bastión |
| SVC-01 | Sin servicios innecesarios |
| KRN-01 | Parámetros de red del kernel |
| AUTH-01 | Caducidad de contraseñas |
| UPD-01 | Actualizaciones automáticas |
| FS-01 | Permisos de archivos sensibles |

Los controles están inspirados en CIS Ubuntu 24.04 Nivel 1 (`labssh/scripts/controls.sh`).

---

## 3. Documentación técnica

### 3.1 Contrato gRPC (`api/c2.proto`)

El código Go de `proto_gen/` se genera desde el `.proto` con `protoc`.

| Servicio | RPC | Qué hace |
|---|---|---|
| `MachinesService` | `ListMachines` | Todas las máquinas con su estado |
| | `GetMachine` | Una máquina. `scan` y `hardening` la usan para validar el `machine_id` antes de trabajar |
| `ScanService` | `ScanDLP` | Escaneo de datos confidenciales; devuelve los hallazgos (`findings`) con los números enmascarados |
| | `ScanMalware` | Escaneo por firma SHA-256; devuelve los archivos que coinciden |
| `HardeningService` | `ApplyHardening` | Revisión y corrección de los 9 controles; devuelve la tabla antes/después y el puntaje |
| | `CheckLab` | Revisión de la conexión SSH con cada VM y con el bastión |
| | `ResetLab` | Escenario inicial en todas las VMs, en paralelo |
| | `ReleaseMachine` | Quita el aislamiento de red de una VM |

Mensaje principal:

```proto
message Machine {
  string id = 1;
  string hardening_status = 2;      // OK o FAIL
  bool has_confidential_data = 3;
  bool is_blocked = 5;              // en modo vms, la plataforma aisló la VM
  int32 hardening_score = 6;        // controles que pasan
  int32 hardening_total = 7;        // controles evaluados (9)
}
```

Cada backend responde con la cabecera `x-instance-id` (el nombre de su Pod) y publica el servicio estándar de salud `grpc.health.v1.Health` y *reflection*.

### 3.2 API REST (`api-rest`)

El navegador solo habla REST/JSON con `api-rest` (a través de Nginx en el puerto 8000), que traduce cada ruta a una llamada gRPC:

| Método | Ruta | RPC |
|---|---|---|
| GET | `/api/machines` | `MachinesService/ListMachines` |
| GET | `/api/machines/{id}` | `MachinesService/GetMachine` |
| POST | `/api/machines/{id}/release` | `HardeningService/ReleaseMachine` |
| POST | `/api/scan/dlp/{id}` | `ScanService/ScanDLP` |
| POST | `/api/scan/malware/{id}` | `ScanService/ScanMalware` |
| POST | `/api/hardening/{id}` | `HardeningService/ApplyHardening` |
| GET | `/api/lab/status` | `HardeningService/CheckLab` |
| POST | `/api/lab/reset` | `HardeningService/ResetLab` |
| GET | `/heartbeat` | Salud de `api-rest` (puerto 8081 sin TLS, para las probes) |

- **Errores:** los códigos gRPC se traducen a HTTP: `NotFound` → 404, `InvalidArgument` → 400, `Unavailable` → 503, `DeadlineExceeded` → 504 y el resto → 500.
- **Réplicas en las cabeceras:** cada respuesta trae `X-Instance-Id` (la réplica de `api-rest`) y `X-Backend-Instance` (la réplica del backend que atendió).
- **Plazos:** las operaciones por SSH tienen plazos más largos: 30 s para escaneos y liberación, 45 s para hardening, 15 s para el estado del laboratorio y 55 s para el reinicio. Nginx corta a los 60 s.

### 3.3 Mensajería asíncrona (Kafka)

| Tópico | Lo publica | Eventos | Lo consumen (grupo) |
|---|---|---|---|
| `scan.dlp.completed` | scan | `DLPScanCompleted` | `machines-service`, `audit-service` |
| `scan.malware.completed` | scan | `MalwareScanCompleted` | `machines-service` (solo en modo `folders`), `audit-service`, `remediation-service` |
| `hardening.applied` | hardening | `HardeningApplied` | `machines-service`, `audit-service` |
| `response.actions` | hardening | `IncidentContained`, `MachineReleased`, `LabReset` (cabecera `event-type`) | `machines-service`, `audit-service` |

- **3 particiones por tópico:** hasta 3 réplicas del mismo grupo trabajan en paralelo (una partición de cada tópico por réplica).
- **Llave = `machine_id`:** orden garantizado por máquina. Por eso las tres acciones de respuesta comparten un tópico: "contenida → liberada → reiniciada" de una misma VM nunca llega en desorden.
- **Entrega "al menos una vez":** el offset se confirma después de procesar el mensaje, y los consumidores son idempotentes (marcar dos veces una máquina como bloqueada, o repetir una cuarentena, da el mismo resultado). Cada mensaje se reintenta hasta 3 veces.
- Los tópicos los crean los servicios al arrancar (`kafkax.EnsureTopics`). Los eventos están definidos en `events/events.go`.

### 3.4 Base de datos

PostgreSQL con una sola tabla, a la que solo accede `machines`:

| Columna | Tipo | Significado |
|---|---|---|
| `id` | `VARCHAR(50)` (llave primaria) | `groso1`, `groso2` (modo `vms`) o `machine_1..3` (modo `folders`) |
| `hardening_status` | `VARCHAR(20)` | `OK` o `FAIL` |
| `has_confidential_data` | `BOOLEAN` | Resultado del último escaneo DLP |
| `is_blocked` | `BOOLEAN` | Máquina aislada (modo `vms`) o bloqueada por malware (modo `folders`) |
| `hardening_score` | `INTEGER` | Controles que pasan |
| `hardening_total` | `INTEGER` | Controles evaluados |

Al arrancar en un modo, `machines` deja en la tabla solo las máquinas de ese modo.

### 3.5 Seguridad: mTLS

`certs.sh` (o `make certs`) crea una CA propia (`C2-CA`) y un certificado por identidad, firmado por esa CA. Cada servicio usa **un solo certificado** para todas sus conexiones, montado desde un Secret en `/etc/ssl/certs/grpc` (`tls.crt`, `tls.key` y `ca.crt`).

| Identidad | Papel | SAN |
|---|---|---|
| `machines`, `scan`, `hardening` | Servidor gRPC; `scan` y `hardening` también son clientes (`GetMachine`) | `<servicio>`, `<servicio>.default.svc.cluster.local`, `localhost`, `127.0.0.1` |
| `nginx-gateway` | Servidor (puerto 9000) y cliente hacia los backends y hacia `api-rest` | `nginx-gateway`, …, `localhost`, `127.0.0.1` |
| `api-rest` | Cliente gRPC y servidor HTTPS (puerto 8080) para Nginx | `api-rest`, …, `localhost`, `127.0.0.1` |
| `kafka` | Servidor (listener `MTLS` en el puerto 9092) | `kafka`, …, `localhost`, `127.0.0.1` |
| `audit`, `grpcurl` | Solo clientes | — |

- **Dónde se exige:** en cada servidor gRPC Go (`tls.RequireAndVerifyClientCert`), en Nginx (`ssl_verify_client on`, y `grpc_ssl_verify` hacia los backends), en el broker de Kafka (`ssl.client.auth=required`) y en `api-rest`. Una conexión sin certificado, o con uno de otra CA, se rechaza en el handshake.
- **Verificación del nombre:** cada cliente comprueba que el servidor tenga en su SAN el nombre al que se conectó (`nginx-gateway`, `kafka` o el del backend).
- **Sin TLS, a propósito:**
  - **Navegador → Nginx:** un navegador no tiene certificado de cliente.
  - **PostgreSQL:** solo lo usa `machines` dentro del cluster.
  - **Telemetría:** viaja al Collector sin TLS.
  - **Puertos de salud** (50052 en los backends, 8081 en `api-rest`): las probes de Kubernetes no presentan certificado y esos puertos solo responden "estoy vivo".

### 3.6 Observabilidad

Los servicios Go solo conocen al **OpenTelemetry Collector**: le envían todo por OTLP, y él lo reparte. La telemetría se activa solo si existe la variable `OTEL_EXPORTER_OTLP_ENDPOINT`, que definen los manifiestos de Kubernetes.

| Pilar | Cómo se genera | Dónde se ve |
|---|---|---|
| **Trazas** | `otelhttp` en `api-rest`, `otelgrpc` en cliente y servidor gRPC, spans propios para PostgreSQL, Kafka (`publish` / `process`) y cada comando SSH | Jaeger (http://localhost:16686) y Grafana |
| **Métricas** | Las de `otelgrpc` y `otelhttp` (`rpc_server_call_duration_seconds`, `http_server_request_duration_seconds`) y métricas propias: `c2_scans_total`, `c2_events_published_total`, `c2_events_consumed_total`, `c2_ssh_commands_total` y `c2_ssh_duration_seconds` | Prometheus (http://localhost:9090) y Grafana |
| **Logs** | `slog` en JSON por la salida estándar (`kubectl logs`) y por OTLP hacia Loki. Los logs de una petición llevan `trace_id` y `span_id` | Grafana → Explore → Loki |

- **Una sola traza para todo el flujo:** el contexto (`traceparent`) viaja en la metadata gRPC, Nginx lo reenvía y también va **dentro de cada mensaje de Kafka**. Un escaneo se ve como una sola traza, desde la petición REST hasta el `UPDATE` que hace `machines` al consumir el evento.
- **Réplicas separables:** cada servicio informa `service.name` (en Prometheus, la etiqueta `job`) y `service.instance.id` = nombre del Pod (la etiqueta `instance`), así que las 3 réplicas se ven por separado en Grafana y en Jaeger.
- **Grafana** llega configurado (*provisioning*):
  - **Fuentes de datos:** Prometheus, Jaeger y Loki, enlazadas. Desde un log se salta a su traza ("Ver traza en Jaeger"), y desde un span a sus logs ("Logs for this span").
  - **Dashboard "C2 - Microservicios"** (carpeta C2), con 9 paneles: llamadas gRPC por servicio y por réplica, latencia p95, errores gRPC, peticiones REST por código, eventos de Kafka, escaneos por resultado, eventos procesados por réplica de `machines` y logs.

### 3.7 Estructura del repositorio

```
api/c2.proto              Contrato gRPC (servicios y mensajes)
proto_gen/                Código generado desde c2.proto (no se edita a mano)
common/                   Código compartido por los servicios Go
  common.go               Arranque del servidor gRPC, cliente gRPC, registro en Consul (solo compose)
  tls.go                  Certificados para mTLS (gRPC, Kafka y HTTPS)
  telemetry.go            OpenTelemetry: trazas, métricas y logs
events/, kafkax/          Tópicos, eventos y funciones de Kafka (crear tópicos, publicar, consumir)
labssh/                   Cliente SSH del laboratorio de VMs (bastión, huellas, inventario)
  scripts/                Scripts que se ejecutan dentro de las VMs (controles, escaneos, cuarentena, aislamiento)
service_machines/         gRPC MachinesService + PostgreSQL + consumidor de Kafka
service_scan/             gRPC ScanService (DLP y malware), publica en Kafka
service_hardening/        gRPC HardeningService, publica en Kafka y contiene las VMs con malware
service_audit/            Consumidor de Kafka (registro de auditoría)
api_rest/                 Traductor REST → gRPC para el navegador
frontend/                 Dashboard (HTML + JavaScript)
data_machines/            Archivos de las 3 máquinas simuladas (modo folders)
lab/                      Inventario de las VMs, firmas de malware, huellas de host y acceso SSH a mano
  vbox/deep_reset.sh      Restaura los snapshots de VirtualBox
k8s/                      Manifiestos de Kubernetes (uno por componente) y scripts
  observability/          Collector, Jaeger, Prometheus, Loki y Grafana (con el dashboard)
  kubernetes_flow.sh      Despliegue completo, en orden
  port-forward.sh         Abre todas las interfaces en localhost
  reset_demo.sh           Deja la demo en su estado inicial
  load.sh                 Tráfico continuo para ver las métricas
certs.sh                  Genera la CA y un certificado por servicio (carpeta certs/)
docker-compose.yml        Versión con docker-compose: Consul + HAProxy + 2 Nginx (sin TLS ni observabilidad)
nginx-gateway/, haproxy/  Configuración de Nginx y HAProxy para docker-compose
Makefile                  Atajos (build_all, deploy, ports, reset_demo, lab_vms, ...)
```

---

## 4. Cómo levantarlo

### 4.1 Kubernetes con Minikube

**Herramientas:** Docker, [Minikube](https://minikube.sigs.k8s.io/), `kubectl`, `make`, `openssl` y, para las pruebas, [`grpcurl`](https://github.com/fullstorydev/grpcurl). Se probó con Minikube v1.39.0 (Kubernetes v1.37), kubectl v1.37.3 y grpcurl v1.9.3 en Fedora 44.

```bash
# 1. Cluster (unos 22 Pods: 4 CPU y 8 GB)
minikube start --driver=docker --cpus=4 --memory=8g

# 2. Construir las 6 imágenes del proyecto DENTRO de Minikube (~2 min la primera vez)
make build_all

# 3. Compartir ./data_machines con Minikube. Se queda corriendo: dejar esta terminal abierta
make mount_data

# 4. (otra terminal) Desplegar: crea los certificados (si no existen), los Secrets y aplica
#    k8s/ y k8s/observability/ en orden; espera a que todo esté listo (~1-2 min)
make deploy

# 5. (otra terminal) Abrir todas las interfaces; Ctrl+C las cierra
make ports
```

Sin el laboratorio de VMs (sección 4.3), poner `LAB_MODE: "folders"` en `k8s/lab.yaml` antes del paso 4 (o, con el cluster ya arriba, `make lab_folders`).

| Interfaz | Dirección |
|---|---|
| Dashboard | http://localhost:8080 |
| API REST | http://localhost:8000/api/machines |
| gRPC (grpcurl, con certificado) | `localhost:9000` |
| Grafana (sin usuario) | http://localhost:3000 → Dashboards → C2 → **C2 - Microservicios** |
| Jaeger | http://localhost:16686 |
| Prometheus | http://localhost:9090 |

Otros comandos:

```bash
make reset_demo                             # datos de la demo en su estado inicial (en modo vms, también las VMs)
make lab_folders / make lab_vms             # cambia LAB_MODE en el cluster sin redesplegar
make load                                   # tráfico continuo para ver las métricas
kubectl get deploy,rs,pods -o wide          # réplicas
kubectl logs -f -l app=nginx-gateway --prefix   # qué Pod atendió cada llamada
kubectl logs -f deploy/audit                # eventos de Kafka en vivo
```

Si se cambia el código de un servicio: `make build_<servicio>` y `kubectl rollout restart deploy/<servicio>` (la etiqueta de la imagen no cambia, así que Kubernetes no ve la diferencia solo). Si se cambia un ConfigMap o se regeneran los certificados (`make certs`), `make deploy` reinicia solo lo que cambió.

**En Windows (Git Bash):** si no hay `make`, se pueden correr los mismos comandos del `Makefile` a mano (por ejemplo `bash k8s/kubernetes_flow.sh`). `certs.sh` ya exporta `MSYS_NO_PATHCONV=1`. En comandos con rutas `/...` (por ejemplo `kubectl exec ... /opt/kafka/bin/...`) hay que anteponer `MSYS_NO_PATHCONV=1`.

### 4.2 docker-compose (alternativa sin Kubernetes)

```bash
docker compose up --build        # 19 contenedores; esperar ~30 s
# Dashboard http://localhost    Consul http://localhost:8500/ui    HAProxy http://localhost:8404/stats
docker compose down
```

En esta versión, Consul y consul-template descubren las réplicas y HAProxy reparte el tráfico entre 2 Nginx. No hay mTLS ni observabilidad: el código los activa solo cuando existen sus variables de entorno (`GRPC_TLS_DIR`, `KAFKA_TLS_DIR`, `REST_TLS_DIR` y `OTEL_EXPORTER_OTLP_ENDPOINT`), y compose no las define. **No levantar compose y los port-forward de Kubernetes al mismo tiempo:** usan los mismos puertos 8000 y 9000.

### 4.3 Laboratorio de VMs

1. **VMs** (VirtualBox, red interna `lab-groso`):

   | VM | IP | Papel |
   |---|---|---|
   | `grosogw` | 172.23.45.254 | Bastión y salida a internet |
   | `groso1` | 172.23.45.10 | Máquina administrada |
   | `groso2` | 172.23.45.20 | Máquina administrada |
   | `grosomaligno` (Kali) | 172.23.45.50 | Solo para comprobar los cambios "desde afuera" |

   Las tres primeras con Ubuntu 24.04, `openssh-server`, `ufw`, `iptables` y `unattended-upgrades`. Se recomienda **1 vCPU** por VM: con varias, VirtualBox llegaba a congelarlas unos segundos en reposo.
2. **SSH de root para el arranque:** en las tres, `/etc/ssh/sshd_config.d/01-c2-lab.conf` con `PermitRootLogin yes` y `PasswordAuthentication yes`, y `systemctl restart ssh` (root viene bloqueado en Ubuntu: darle contraseña con `passwd root`).
3. **Reenvío de puerto al bastión** (con el GW encendido):
   ```bash
   VBoxManage controlvm grosogw natpf1 "c2-ssh,tcp,,2222,,22"
   ```
4. **Llave de la plataforma** (`lab/keys/` está en `.gitignore` y `.dockerignore`: nunca va al repositorio ni a una imagen):
   ```bash
   mkdir -p lab/keys && ssh-keygen -t ed25519 -N "" -C c2-platform -f lab/keys/c2_lab_ed25519
   K=lab/keys/c2_lab_ed25519
   INSTALL='mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'
   cat $K.pub | ssh -p 2222 root@localhost "$INSTALL"                                   # grosogw
   cat $K.pub | ssh -F lab/ssh_config -o PubkeyAuthentication=no groso1 "$INSTALL"
   cat $K.pub | ssh -F lab/ssh_config -o PubkeyAuthentication=no groso2 "$INSTALL"
   ```
   Después, **solo en el GW**, cambiar el drop-in a `PasswordAuthentication no`: el puerto 2222 queda abierto en la red local.
5. **Huellas de host** en `lab/hostkeys.txt` (formato en `lab/hostkeys.example.txt`):
   ```bash
   for h in grosogw groso1 groso2; do echo "$h $(ssh -F lab/ssh_config $h 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print $2}')"; done > lab/hostkeys.txt
   ```
6. **`make deploy`**: crea el ConfigMap `lab-inventory` (`lab/inventory.json` + `lab/signatures.json`) y, si existen la llave y las huellas, el Secret `lab-ssh-secret`. `scan` y `hardening` los montan en `/etc/c2/lab`.
7. **Comprobar:** `curl -s localhost:8000/api/lab/status` → `"lab_mode":"vms"` y `reachable: true` en `groso1`, `groso2` y el bastión. Luego `make reset_demo` (o el botón rojo "Reiniciar laboratorio") deja las dos VMs en el escenario inicial.
8. **Opcional, reinicio profundo:** con el escenario recién reiniciado, `VBoxManage snapshot groso1 take 01-escenario --live` (igual para `groso2`). `make deep_reset` restaura ese snapshot y alinea la base de datos (~14 s).

Para entrar a mano a una VM, desde la raíz del proyecto: `ssh -F lab/ssh_config groso1` (el archivo declara la llave y el salto por el bastión).

---

## 5. Pruebas

Se ejecutaron el 2026-12-01 y el 2026-12-02 en el cluster descrito arriba. Las salidas son reales (recortadas). Los nombres de los Pods cambian en cada despliegue.

### 5.1 Kubernetes: réplicas y tolerancia a fallos

```bash
$ kubectl get deploy machines scan hardening
NAME        READY   UP-TO-DATE   AVAILABLE   AGE
machines    3/3     3            3           38h
scan        3/3     3            3           38h
hardening   3/3     3            3           38h

$ kubectl get rs,pods -l app=machines
machines-5448cbc44d         3     3     3     17m     # el ReplicaSet activo
machines-54d8fcf86f         0     0     0     14h     # anteriores (uno por cada cambio de la plantilla)
...
machines-5448cbc44d-frvmx   1/1   Running   0     17m
machines-5448cbc44d-gp7pk   1/1   Running   0     17m
machines-5448cbc44d-xq4r7   1/1   Running   0     17m
```

Cada Deployment conserva sus ReplicaSets anteriores con 0 Pods (Kubernetes los guarda para poder regresar a una versión anterior con `kubectl rollout undo`). El activo es el que tiene 3/3.

**Borrar un Pod mientras se atienden peticiones.** Se mandó una petición cada 0.25 s durante ~22 s y se borró un Pod a los 2 s:

| Pod borrado | Respuestas |
|---|---|
| `scan` | 80/80 HTTP 200 |
| `machines` | 80/80 HTTP 200 |
| `api-rest` | 80/80 HTTP 200 |

```bash
$ kubectl delete pod scan-5749df5fb9-rm5f8
$ kubectl get pods -l app=scan          # el reemplazo aparece en ~2 s
$ kubectl get endpointslices -l kubernetes.io/service-name=scan   # IPs de los Pods listos
```

Al borrar un Pod, Kubernetes primero lo saca del Service y espera 5 s (`preStop`). Luego el servicio hace `GracefulStop`, sale del consumer group de Kafka y termina. El ReplicaSet crea otro Pod de inmediato.

### 5.2 gRPC con grpcurl (mTLS)

El puerto gRPC exige certificado de cliente. `make deploy` crea uno para grpcurl en `certs/`:

```bash
TLS="-cacert certs/ca.crt -cert certs/grpcurl.crt -key certs/grpcurl.key"
P="-import-path api -proto c2.proto"      # Nginx solo enruta c2.*, así que se usa el .proto
```

**A través del balanceador** (Service `nginx-gateway` → Nginx → réplicas):

```bash
$ grpcurl $TLS $P localhost:9000 list
c2.HardeningService
c2.MachinesService
c2.ScanService

$ grpcurl $TLS $P localhost:9000 c2.MachinesService/ListMachines
{ "machines": [ { "id": "groso1", "hardeningStatus": "FAIL", "hardeningTotal": 9 },
                { "id": "groso2", "hardeningStatus": "FAIL", "hardeningTotal": 9 } ] }

$ grpcurl -v $TLS $P -d '{"machine_id":"groso2"}' localhost:9000 c2.ScanService/ScanMalware    # ×6
x-instance-id: scan-8689969d4c-rfntr
x-instance-id: scan-8689969d4c-8ffm2
x-instance-id: scan-8689969d4c-nxpj9
x-instance-id: scan-8689969d4c-rfntr      # Nginx reparte cada llamada entre las 3 réplicas
x-instance-id: scan-8689969d4c-8ffm2
x-instance-id: scan-8689969d4c-nxpj9

$ grpcurl $TLS $P -d '{"machine_id":"groso2"}' localhost:9000 c2.ScanService/ScanDLP
{ "machineId": "groso2",
  "scannedFiles": [ "/root", "/home", "/srv", "/opt", "/var/tmp", "/tmp" ],
  "message": "Escaneo DLP completado en groso2: no se detectó información confidencial." }

$ grpcurl $TLS $P -d '{"machine_id":"machine_x"}' localhost:9000 c2.HardeningService/ApplyHardening
ERROR:
  Code: NotFound
  Message: machine machine_x not found
```

(grpcurl no muestra los campos en `false` ni en 0: son los valores por defecto de proto3.)

La cabecera `x-instance-id` la agrega cada backend con el nombre de su Pod. Comunicación entre servicios: `ScanDLP` llama a `GetMachine` a través del mismo balanceador, y se ve en el log de Nginx. La línea de `GetMachine` aparece primero porque Nginx escribe cada línea al **terminar** la llamada:

```
$ kubectl logs -l app=nginx-gateway --prefix
POST /c2.MachinesService/GetMachine HTTP/2.0 -> machines-5448cbc44d-xq4r7 (10.244.0.165:50051) status=200   # la llamada de scan
POST /c2.ScanService/ScanDLP HTTP/2.0 -> scan-8689969d4c-rfntr (10.244.0.175:50051) status=200
```

**Pruebas negativas del mTLS:**

| Prueba | Comando | Resultado |
|---|---|---|
| Sin certificado de cliente | `grpcurl -cacert certs/ca.crt $P localhost:9000 ...` | `400 (Bad Request)`: Nginx rechaza la llamada y nunca llega a un backend |
| Certificado de **otra CA** | `-cert intruso.crt -key intruso.key` | `400 (Bad Request)` |
| Sin TLS | `grpcurl -plaintext $P localhost:9000 ...` | `context deadline exceeded` |
| Cliente que no confía en la CA | sin `-cacert` | `x509: certificate signed by unknown authority` |

```bash
$ echo | openssl s_client -connect localhost:9000 -CAfile certs/ca.crt -servername nginx-gateway
subject=CN=nginx-gateway   issuer=CN=C2-CA
Acceptable client certificate CA names
CN=C2-CA                                  # el servidor PIDE certificado de cliente
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
```

**Directo a un Pod** (el propio servidor Go hace el mTLS). Si el servidor rechaza un handshake, el port-forward se cae y hay que volver a abrirlo:

```bash
$ kubectl port-forward pod/<pod-de-machines> 50051:50051 50052:50052

$ grpcurl $TLS localhost:50051 list                 # reflection
c2.MachinesService
grpc.health.v1.Health
grpc.reflection.v1.ServerReflection
grpc.reflection.v1alpha.ServerReflection

$ openssl s_client -connect 127.0.0.1:50051 -CAfile certs/ca.crt -ign_eof </dev/null
... tlsv13 alert certificate required ...          # sin certificado: rechazo EN EL HANDSHAKE
$ openssl s_client ... -cert intruso.crt -key intruso.key -ign_eof </dev/null
... tlsv1 alert unknown ca ...                     # certificado de otra CA
```

(grpcurl solo muestra `context deadline exceeded` cuando un servidor Go rechaza el handshake; `openssl` muestra el motivo.)

El puerto **50052** no tiene TLS y solo atiende el chequeo de salud, porque las probes `grpc` de Kubernetes no saben hablar TLS. No expone datos: `grpc.health.v1.Health/Check` responde `SERVING`, y `c2.MachinesService/ListMachines` responde `Unimplemented`.

### 5.3 mTLS en Kafka y en Nginx → api-rest

**Kafka.** Las herramientas `kafka-*.sh` también necesitan certificado:

```bash
CC="--command-config /etc/kafka/client/client.properties"
$ kubectl exec kafka-0 -- /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 $CC --list
__consumer_offsets
hardening.applied
response.actions
scan.dlp.completed
scan.malware.completed
```

| Prueba contra Kafka (`:9092`) | Resultado |
|---|---|
| Cliente sin TLS | Nunca conecta |
| Cliente TLS sin certificado | `failed authentication` (cliente Java); `bad certificate` (openssl) |
| Certificado de otra CA | `certificate unknown` |
| Certificado de la CA | `TLSv1.3`, `Acceptable client certificate CA names: CN=C2-CA` |

En el log del broker queda cada rechazo: `Failed authentication with /10.244.0.23 (SSL handshake failed)`.

**api-rest** (HTTPS con mTLS en `:8080`; solo `/heartbeat` sin TLS en `:8081`, para las probes):

```bash
$ kubectl port-forward pod/<pod-de-api-rest> 18080:8080 18081:8081
$ curl --cacert certs/ca.crt --cert certs/grpcurl.crt --key certs/grpcurl.key https://localhost:18080/api/machines/groso2
HTTP/2 200
$ curl --cacert certs/ca.crt https://localhost:18080/api/machines
curl: (56) ... tlsv13 alert certificate required
$ curl http://localhost:18080/api/machines
Client sent an HTTP request to an HTTPS server.
```

### 5.4 Kafka

```bash
$ kubectl exec kafka-0 -- /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 $CC --describe
Topic: scan.dlp.completed       PartitionCount: 3   ReplicationFactor: 1
Topic: scan.malware.completed   PartitionCount: 3   ReplicationFactor: 1
Topic: hardening.applied        PartitionCount: 3   ReplicationFactor: 1
Topic: response.actions         PartitionCount: 3   ReplicationFactor: 1

$ kubectl exec kafka-0 -- /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 $CC --describe --group machines-service
TOPIC                   PARTITION  LAG  CONSUMER-ID
scan.dlp.completed      0          0    main@machines-5448cbc44d-frvmx
scan.dlp.completed      1          0    main@machines-5448cbc44d-gp7pk
scan.dlp.completed      2          0    main@machines-5448cbc44d-xq4r7
...                                     # cada réplica de machines tiene una partición de cada tópico
```

| Grupo | Consumidores | Particiones |
|---|---|---|
| `machines-service` | las 3 réplicas de `machines` | una de cada tópico por réplica (12 en total), LAG 0 |
| `audit-service` | `audit` | las 12 |
| `remediation-service` | las 3 réplicas de `hardening` | una de `scan.malware.completed` por réplica |

Un escaneo produce **un evento** que llega a los dos grupos (fan-out). Los tres logs llevan el mismo `trace_id`:

```
scan:     published scan.dlp.completed event 254a6dc6-... for groso2 (0 archivos con tarjetas)
machines: [machines-5448cbc44d-frvmx] scan.dlp.completed -> groso2.has_confidential_data = false (partition=0 offset=273)
audit:    [audit] scan.dlp.completed DLPScanCompleted machine=groso2 (partition=0 offset=273) {"event_id":"254a6dc6-...", ...}
```

Una ráfaga de 56 eventos dio **publicados = consumidos por machines-service = consumidos por audit-service** (métricas de la sección 5.5). Si Kafka se reinicia, `machines` y `audit` se reinician también (Kubernetes los levanta), se reconectan y procesan lo pendiente (LAG 0).

### 5.5 Observabilidad

**Trazas (Jaeger, http://localhost:16686).** Una sola traza cubre todo el escaneo, incluida la parte asíncrona por Kafka. Escaneo DLP de groso2 desde el dashboard:

```
servicio  operación                                inicio    duración   réplica
api-rest  POST /api/scan/dlp/groso2                  0.0 ms   255.2 ms   api-rest-6f68cdcbb5-vwvmh
  api-rest  c2.ScanService/ScanDLP                   0.0 ms   255.1 ms
    scan      c2.ScanService/ScanDLP                 3.0 ms   251.6 ms   scan-8689969d4c-rfntr
      scan      c2.MachinesService/GetMachine       84.2 ms     6.1 ms
        machines  c2.MachinesService/GetMachine     89.1 ms     1.0 ms   machines-5448cbc44d-gp7pk
          machines  SELECT machines                 89.2 ms     0.8 ms
      scan      ssh groso2 dlp_scan                 90.4 ms   143.8 ms
      scan      publish scan.dlp.completed         234.3 ms    20.2 ms
        machines  process scan.dlp.completed       254.8 ms     1.7 ms   machines-5448cbc44d-frvmx
          machines  UPDATE machines                254.9 ms     1.5 ms
        audit     process scan.dlp.completed       255.1 ms     0.1 ms   audit-74b7cddd4b-2kbbp
```

Son 11 spans en 4 servicios con un solo `trace_id`. Cada span indica qué Pod lo hizo: el `GetMachine` lo atendió la réplica que eligió Nginx (`gp7pk`), y el `UPDATE`, la réplica dueña de la partición de groso2 en Kafka (`frvmx`). El paso más lento es el comando SSH dentro de la VM.

**Métricas (Prometheus y Grafana).** Dashboard **C2 - Microservicios** (9 paneles, filtro por servicio):

| Panel | Consulta (PromQL) |
|---|---|
| Llamadas gRPC/s por servicio y **por réplica** | `sum by (instance) (rate(rpc_server_call_duration_seconds_count{job="scan"}[1m]))` → con `make load`, las 3 réplicas con 0.32/s cada una |
| Latencia p95 | `histogram_quantile(0.95, sum by (le, job) (rate(rpc_server_call_duration_seconds_bucket[5m])))` |
| Errores gRPC | `... {rpc_response_status_code!="OK"}` → `NOT_FOUND` de las máquinas inexistentes |
| REST por código | `sum by (http_response_status_code) (rate(http_server_request_duration_seconds_count[1m]))` |
| Eventos de Kafka | `c2_events_published_total{topic}` y `c2_events_consumed_total{topic, group}` (métricas propias) |
| Escaneos | `c2_scans_total{tipo, detectado}` (métrica propia) |
| Eventos por réplica de machines | reparto de particiones del consumer group |
| Logs | Loki: `{service_name=~"$servicio"}` |

`job` es el servicio e `instance` el Pod. Al borrar un Pod, su línea desaparece y aparece la del nuevo. Los comandos SSH del laboratorio tienen sus propias métricas: `c2_ssh_commands_total{machine, script, result}` y `c2_ssh_duration_seconds`.

**Logs (Loki, desde Grafana → Explore).** Cada log va a la salida estándar como JSON y a Loki por OTLP. Los que se escriben dentro de una petición llevan `trace_id`:

```
{service_name=~".+"} | trace_id="399d6a69fd473bbd2f357c56e8ac2792"
  scan     | published scan.dlp.completed event 254a6dc6-... for groso2 (0 archivos con tarjetas)
  machines | [machines-5448cbc44d-frvmx] scan.dlp.completed -> groso2.has_confidential_data = false
  audit    | [audit] scan.dlp.completed DLPScanCompleted machine=groso2 ...

$ kubectl logs -l app=scan | grep 399d6a69
{"time":"2026-12-02T21:41:17.077Z","level":"INFO","msg":"published scan.dlp.completed event ... for groso2 (0 archivos con tarjetas)",
 "trace_id":"399d6a69fd473bbd2f357c56e8ac2792","span_id":"5f365119894bf0fb"}
```

En Grafana, al abrir un log aparece el enlace **"Ver traza en Jaeger"**, y desde un span de Jaeger, **"Logs for this span"**.

### 5.6 docker-compose (sin TLS)

Con compose se prueba igual, pero con `-plaintext` y a través de HAProxy (`localhost:9000`):

```bash
$ grpcurl -plaintext -import-path api -proto c2.proto localhost:9000 c2.MachinesService/ListMachines
$ grpcurl -v -plaintext -import-path api -proto c2.proto localhost:9000 c2.MachinesService/ListMachines   # ×6
x-instance-id: machines-3, machines-3, machines-1, machines-1, machines-2, machines-2

# Directo a una réplica (reflection), dentro de la red de compose:
$ docker run --rm --network <carpeta>_c2_network fullstorydev/grpcurl:v1.9.3 -plaintext scan-1:50051 list
$ docker run --rm --network <carpeta>_c2_network fullstorydev/grpcurl:v1.9.3 -plaintext hardening-3:50051 grpc.health.v1.Health/Check
{ "status": "SERVING" }

# Tolerancia a fallos: Consul saca la réplica y las llamadas siguen en las otras
$ docker stop scan-2      # "deregistered scan-2 from consul"
$ docker kill machines-3  # sin aviso; Nginx reintenta en otra réplica y Consul la marca como caída

# Kafka: consumidor caído y recuperación
$ docker stop audit; (2 escaneos); kafka-consumer-groups.sh --describe --group audit-service   # LAG 2
$ docker start audit      # procesa los eventos atrasados desde su offset
```

(`<carpeta>` es el nombre de la carpeta del proyecto en minúsculas: compose nombra así la red.)

### 5.7 Laboratorio de VMs: `CheckLab`, `ApplyHardening`, `ResetLab`, escaneos reales y `ReleaseMachine`

Requiere las VMs y el reenvío de la sección 4.3, y `LAB_MODE=vms`. Camino de cada conexión: Pod → `host.minikube.internal:2222` → reenvío NAT de VirtualBox → GrosoGW:22 → salto SSH a la VM.

```bash
$ grpcurl $TLS $P localhost:9000 c2.HardeningService/CheckLab
{
  "labMode": "vms",
  "machines": [
    { "machineId": "groso1", "ip": "172.23.45.10", "reachable": true, "latencyMs": "374",
      "hostname": "groso1", "kernel": "6.8.0-142-generic" },
    { "machineId": "groso2", "ip": "172.23.45.20", "reachable": true, "latencyMs": "185",
      "hostname": "groso2", "kernel": "6.8.0-138-generic" }
  ],
  "bastion": { "machineId": "grosogw", "ip": "172.23.45.254", "reachable": true }
}

$ curl -s localhost:8000/api/lab/status          # lo mismo por REST
{"lab_mode":"vms","machines":[{"machine_id":"groso1","ip":"172.23.45.10","reachable":true,...},...]}
```

| Prueba | Resultado |
|---|---|
| groso2 apagada | groso1 responde normal; groso2 con `"error": "groso2 no responde por SSH: ssh: rejected: connect failed (\"No route to host\")"` en 2–3 s, sin colgarse |
| groso2 apagada hace unos segundos (el GW todavía la tiene en su caché ARP) | groso2 con `"la VM no contestó en 5s (el bastión sí responde)"` en 5 s |
| Bastión apagado | Las tres filas con `connection refused` al instante; el resto del sistema sigue funcionando |
| `LAB_MODE=folders` | `{ "labMode": "folders" }` (sin máquinas) y el resto del sistema funciona con las carpetas |
| Huella de host incorrecta (prueba fuera del cluster) | `la huella de groso2 no coincide (esperada …, recibida SHA256:xZLF…)`: el cliente no habla con una VM que no es la esperada |

`bastion` es la fila gris del dashboard: el bastión no se administra, y su `reachable` sale de un keepalive SSH sobre la conexión que comparten todas las VMs. En Jaeger (servicio `api-rest`, operación `GET /api/lab/status`) se ve la traza `api-rest` → `hardening` → `ssh groso1 info`, `ssh groso2 info` y `ssh grosogw keepalive`, que empiezan al mismo tiempo.

**Hardening real.** Con groso2 en el escenario inseguro:

```bash
$ grpcurl $TLS $P -d '{"machine_id":"groso2"}' localhost:9000 c2.HardeningService/ApplyHardening
{
  "machineId": "groso2",
  "status": "OK",
  "message": "Hardening aplicado: 0/9 → 9/9",
  "controls": [
    { "id": "SSH-01", "title": "Root solo con llave", "passedAfter": true, "detail": "PermitRootLogin without-password" },
    { "id": "SSH-02", "title": "Sin contraseñas por SSH", "passedAfter": true, "detail": "PasswordAuthentication no" },
    { "id": "FW-01", "title": "Firewall con deny por defecto", "passedAfter": true, "detail": "ufw activo con deny entrante por defecto" },
    ...                                                    # 9 filas (passedBefore: false se omite en el JSON)
  ],
  "score": 9,
  "total": 9
}

$ curl -s -X POST localhost:8000/api/hardening/groso2      # segunda vez, por REST
{"machine_id":"groso2","status":"OK","message":"Ya cumplía la política (9/9)","controls":[...],"score":9,"total":9}

$ curl -s localhost:8000/api/machines/groso2               # machines guardó el puntaje (evento HardeningApplied)
{"id":"groso2","hardening_status":"OK",...,"hardening_score":9,"hardening_total":9}
```

| Prueba | Resultado |
|---|---|
| Desde la Kali (172.23.45.50) y desde groso1, antes / después del hardening | `curl http://172.23.45.20:8080/` lista archivos / tiempo agotado; `ssh root@172.23.45.20` ofrece `publickey,password` / tiempo agotado; el ping sigue respondiendo |
| `ApplyHardening` con `machine_2` en modo `vms` | `NotFound: la máquina machine_2 no está en el inventario del laboratorio` |
| `LAB_MODE=folders` | Corrige `machine_2/config.json` y el JSON no trae `controls`, `score` ni `total` |

Jaeger (operación `c2.HardeningService/ApplyHardening`): `GetMachine` → tres spans `ssh groso2 controls` (revisión, corrección y revisión) → `publish hardening.applied` → `machines` `UPDATE machines`.

**Reiniciar el laboratorio** (botón rojo del Dashboard, `make reset_demo` en modo `vms`, o directo):

```bash
$ grpcurl $TLS $P localhost:9000 c2.HardeningService/ResetLab
{ "results": [ { "machineId": "groso1", "ok": true, "durationMs": "793" },
               { "machineId": "groso2", "ok": true, "durationMs": "709" } ] }

$ curl -s -X POST localhost:8000/api/lab/reset                 # groso2 apagada: fallo parcial
{"results":[{"machine_id":"groso1","ok":true,"duration_ms":909},
            {"machine_id":"groso2","ok":false,"duration_ms":5001,"error":"groso2 no responde por SSH: la VM no contestó en 5s (el bastión sí responde)"}]}

$ kubectl logs deploy/audit | grep LabReset                    # el evento también llega a audit
[audit] response.actions LabReset machine=groso1 (partition=2 offset=0) {"event_id":"a0f5…","scenario":"dlp-malware","total":9,...}
```

Después del reinicio, las dos filas quedan en `FAIL 0/9` (evento `LabReset` en `response.actions` → `machines`). Jaeger (`POST /api/lab/reset`): 13 spans en 4 servicios, con los dos `ssh … controls` en paralelo. Reinicio profundo, si algo se rompe de verdad: `make deep_reset` (restaura el snapshot `01-escenario` de VirtualBox y luego llama a `/api/lab/reset`; tarda ~14 s).

**Escaneo real y contención por eventos.** Con groso1 en el escenario inicial:

```bash
$ grpcurl $TLS $P -d '{"machine_id":"groso1"}' localhost:9000 c2.ScanService/ScanDLP
{
  "machineId": "groso1",
  "scannedFiles": [ "/root", "/home", "/srv", "/opt", "/var/tmp", "/tmp" ],
  "detected": true,
  "message": "ALERTA DLP: 3 números Visa válidos en 1 archivo de groso1.",
  "findings": [ { "path": "/srv/finanzas/clientes.csv",
                  "detail": "3 números Visa válidos: 4111 •••• •••• 1111, 4012 •••• •••• 1881, 4242 •••• •••• 4242" } ]
}

$ grpcurl $TLS $P -d '{"machine_id":"groso1"}' localhost:9000 c2.ScanService/ScanMalware
{
  "machineId": "groso1",
  "scannedFiles": [ "/root/.bash_history", "/root/.bashrc", ... ],      # 19 archivos
  "detected": true,
  "message": "AMENAZA DETECTADA: 1 archivo coincide con C2-Lab.TestSample. Contención solicitada.",
  "findings": [ { "path": "/var/tmp/c2-demo/actualizacion.bin",
                  "sha256": "e42bdff3ca4c132fd034ab59969bf32bcec03cff7d4fd568cae7a44fce55ebe9",
                  "signature": "C2-Lab.TestSample" } ]
}

$ curl -s localhost:8000/api/machines/groso1                     # 0.7 s después del clic
{"id":"groso1",...,"is_blocked":true,...}

$ grpcurl $TLS $P -d '{"machine_id":"groso1"}' localhost:9000 c2.HardeningService/ReleaseMachine
{
  "machineId": "groso1",
  "status": "OK",
  "message": "groso1 liberada: vuelve a tener red. Los archivos en cuarentena se conservan en /var/quarantine/c2."
}

$ curl -s -X POST localhost:8000/api/machines/groso1/release     # lo mismo por REST (botón "Liberar")
```

| Prueba | Resultado |
|---|---|
| Dentro de groso1, después de la detección | El archivo está en `/var/quarantine/c2/<event_id>/` con permisos `----------` y un `manifest.txt` (fecha, hash y ruta original); cadenas `C2_ISOLATE` y `C2_ISOLATE_OUT` al frente de `INPUT` y `OUTPUT` |
| Ping desde el GW / internet desde groso1: antes → aislada → liberada | responde → 100 % perdido → responde; HTTP 200 → falla → HTTP 200 |
| `CheckLab` con groso1 aislada | `reachable: true`: el SSH de gestión desde el bastión es lo único que pasa |
| Borrar la réplica de `hardening` dueña de la partición y escanear | Otra réplica recibe la partición y aísla groso1 en 1.5 s |
| Reiniciar el laboratorio con groso1 aislada | Quita el aislamiento, vacía la cuarentena, regresa la muestra y la fila queda en `is_blocked = false` |
| Repetir `isolate.sh` y `contain.sh` (Kafka entrega "al menos una vez") | No duplica reglas; `SKIP` del archivo que ya no existe |
| `ReleaseMachine` con `machine_1` en modo `vms` | `NotFound: machine machine_1 not found` (en modo `vms` la tabla solo tiene groso1 y groso2) |

Jaeger (`POST /api/scan/malware/groso1`): **una sola traza** de 17 spans en 5 servicios, `ScanMalware` → `ssh groso1 malware_scan` → `publish scan.malware.completed` → `process` en `hardening` → `ssh groso1 contain` → `ssh groso1 isolate` → `publish response.actions` → `machines` `UPDATE machines` (430 ms en total). `kubectl logs deploy/audit` muestra `MalwareScanCompleted` e `IncidentContained`.

---

## 6. Decisiones de diseño

- **Kubernetes reemplaza a Consul, consul-template y HAProxy:** Kubernetes crea los Pods, así que ya sabe cuáles existen y cuáles pasan su revisión de salud. Mantener Consul daría dos fuentes de verdad.
- **Nginx como balanceador gRPC por llamada** (`least_conn`, `max_fails`, `limit_conn`), con `resolve` sobre el DNS de los Services headless (requiere Nginx ≥ 1.27.3).
- **Comunicación síncrona y asíncrona:** el resultado se responde por gRPC y se publica en Kafka. `machines` es el único dueño de la base de datos y la actualiza al consumir los eventos (consistencia eventual, en milisegundos).
- **Coreografía por eventos para la contención:** `scan` publica la detección y `hardening` reacciona; ningún servicio llama directamente a otro para contener una VM.
- **Un certificado por servicio** (su identidad) para todas sus conexiones, sin `extendedKeyUsage`, para que sirva como servidor y como cliente. Basado en el `certs.sh` del ejemplo `K8_Lab` del curso. Los Secrets se montan en `/etc/ssl/certs/grpc`, la misma ruta del ejemplo.
- **Puertos de salud sin TLS** (`50052` en los backends, `8081` en api-rest): las probes de Kubernetes no presentan certificado. Solo responden "estoy vivo".
- **El listener de Kafka se llama `MTLS`** (protocolo SSL): si se llamara `SSL`, el script de arranque de la imagen `apache/kafka` exigiría almacenes Java con contraseña. Así se usan directamente los certificados PEM.
- **OpenTelemetry Collector** como único destino de los servicios: ellos no conocen a Jaeger, Prometheus ni Loki.
- **Jaeger 2.20.0:** desde la 2.21, Jaeger quitó la API `/api/*` que usa el datasource Jaeger de Grafana 13.
- **Laboratorio sin agente:** SSH con scripts embebidos (como Ansible), huellas fijadas y la IP siempre tomada del inventario.
- **`make deploy` reinicia solo lo que cambió:** guarda un hash de la configuración y los certificados de cada componente como anotación de sus Pods (Nginx, Kafka, el Collector, etc. solo leen su configuración al arrancar).

## 7. Limitaciones conocidas

- Kafka tiene **un solo broker** (factor de replicación 1), y Postgres una sola instancia: son puntos únicos de falla. Minikube tiene un solo nodo.
- Jaeger, Prometheus y Loki guardan en memoria o en `emptyDir`: si su Pod se recrea, se pierde lo almacenado.
- Grafana entra sin usuario (rol Admin anónimo) y la telemetría viaja sin TLS: es una demo local por `port-forward`.
- En modo `folders`, el escaneo de malware está simulado: cualquier `.txt` de `machine_1` se marca como malicioso. En modo `vms` se compara el SHA-256 de cada archivo con `lab/signatures.json` (detección por firma, no un antivirus).
- Laboratorio de VMs:
  - La plataforma entra a las VMs como **root**, solo con llave. En producción sería un usuario con `sudo` limitado.
  - **GrosoGW** es el único camino a las VMs: si se cae, no se llega a ninguna.
  - El aislamiento no es persistente: reiniciar la VM lo quita.
  - Con varias vCPUs por VM, VirtualBox llegaba a congelarlas unos segundos en reposo: se usa 1 vCPU.
- Credenciales de Postgres de ejemplo (`c2_user` / `c2_password`); las llaves privadas de `certs/` se generan localmente y no deben publicarse.
- Si Kafka se reinicia, los consumidores terminan y Kubernetes los reinicia (se reconectan solos). En compose, `audit` no se reinicia.

## 8. Solución de problemas

| Síntoma | Causa y solución |
|---|---|
| Pods de scan/hardening en `ContainerCreating` | Falta el montaje: `make mount_data` en otra terminal (y dejarla abierta) |
| `make deploy` dice "falta /data_machines" | Igual que arriba |
| Un `localhost:...` dejó de responder | El port-forward se cayó (pasa al reiniciarse el Pod o tras una prueba negativa de mTLS). `make ports` los reabre solo |
| Cambié el código y no se nota | `make build_<servicio>` + `kubectl rollout restart deploy/<servicio>` |
| Modo `folders`: `machine_2` ya está asegurada y el hardening no cambia nada | `make reset_demo` |
| Dashboard: "Error de conexión…" **y** "Error al cargar las máquinas…" a la vez | Se cayeron los port-forwards: `make ports` |
| Dashboard: un punto rojo en "Probar conexión" | Esa VM está apagada o congelada: encenderla en VirtualBox. Si es el bastión, ninguna VM responde (`connection refused`) |
| Laboratorio: `FailedPrecondition: … el laboratorio no está configurado` | Falta la llave o las huellas (`lab/keys/`, `lab/hostkeys.txt`): sección 4.3 y `make deploy` |
| groso1/groso2 ya endurecidas o aisladas antes de la demo | Botón "Reiniciar laboratorio" o `make reset_demo`; si algo se rompió de verdad, `make deep_reset` |
| Modo `folders`: los escaneos dicen "Archivos analizados: Ninguno" | `make mount_data` no estaba corriendo cuando arrancaron los Pods: abrirlo y `kubectl rollout restart deploy/scan deploy/hardening` |
| Grafana: datasource Jaeger con error 404 | Jaeger ≥ 2.21 en lugar de 2.20.0 |
| compose no arranca: puerto 8000 ocupado | Cerrar los port-forward de Kubernetes (`make ports`) |
