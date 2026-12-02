// Traductor de REST a gRPC (patrón API Gateway o Backend for Frontend)
// Las llamadas gRPC pasan por el balanceador, que las reparte entre las réplicas de cada servicio
package main

import (
	"context"       //Plazo de cada llamada gRPC
	"encoding/json" //Codificación de las respuestas JSON para el frontend
	"log"           //Mensajes en el log
	"net/http"      //Servidor HTTP del REST
	"os"            //Señales del sistema operativo
	"os/signal"     //Captura de SIGTERM para el apagado ordenado
	"strings"       //Manejo de rutas
	"syscall"       //Señales SIGINT y SIGTERM
	"time"          //Plazos de las llamadas

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp" //Trazas y métricas de cada petición REST
	"google.golang.org/grpc"                                        //Opciones de llamada gRPC
	"google.golang.org/grpc/codes"                                  //Códigos de error de gRPC
	"google.golang.org/grpc/metadata"                               //Lectura de la cabecera x-instance-id del backend
	"google.golang.org/grpc/status"                                 //Lectura del código de error de una llamada gRPC

	"c2/common"       //Código compartido entre servicios
	pb "c2/proto_gen" //Código generado desde api/c2.proto
)

// Estructuras JSON que recibe el frontend
type machineJSON struct {
	ID                  string `json:"id"`
	HardeningStatus     string `json:"hardening_status"`
	HasConfidentialData bool   `json:"has_confidential_data"`
	IsBlocked           bool   `json:"is_blocked"`
	HardeningScore      int32  `json:"hardening_score"` //Controles que pasan en modo vms, 0 en modo folders
	HardeningTotal      int32  `json:"hardening_total"` //Controles evaluados en modo vms (9)
}

type scanJSON struct {
	MachineID string        `json:"machine_id"`
	Scanned   []string      `json:"scanned_files"`
	Detected  bool          `json:"detected"`
	Message   string        `json:"message"`
	Findings  []findingJSON `json:"findings,omitempty"` //Hallazgos en modo vms, vacío en modo folders
}

// Hallazgo de un escaneo en modo vms
// En malware trae ruta, sha256 y firma, y en DLP trae ruta y detalle con los números ya enmascarados
type findingJSON struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256,omitempty"`
	Signature string `json:"signature,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type hardeningJSON struct {
	MachineID string        `json:"machine_id"`
	Status    string        `json:"status"`
	Message   string        `json:"message"`
	Controls  []controlJSON `json:"controls,omitempty"` //Tabla de controles antes y después, vacía en modo folders
	Score     int32         `json:"score,omitempty"`
	Total     int32         `json:"total,omitempty"`
}

// Fila de la tabla de controles del hardening en modo vms
type controlJSON struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	PassedBefore bool   `json:"passed_before"`
	PassedAfter  bool   `json:"passed_after"`
	Detail       string `json:"detail"`
}

func toMachineJSON(m *pb.Machine) machineJSON {
	return machineJSON{
		ID:                  m.GetId(),
		HardeningStatus:     m.GetHardeningStatus(),
		HasConfidentialData: m.GetHasConfidentialData(),
		IsBlocked:           m.GetIsBlocked(),
		HardeningScore:      m.GetHardeningScore(),
		HardeningTotal:      m.GetHardeningTotal(),
	}
}

// Respuesta de GET /api/lab/status, que viene de HardeningService.CheckLab
type labMachineJSON struct {
	MachineID string `json:"machine_id"`
	IP        string `json:"ip"`
	Reachable bool   `json:"reachable"`
	LatencyMs int64  `json:"latency_ms"`
	Hostname  string `json:"hostname"`
	Kernel    string `json:"kernel"`
	Error     string `json:"error,omitempty"`
}

func toLabMachineJSON(m *pb.LabMachineStatus) labMachineJSON {
	return labMachineJSON{
		MachineID: m.GetMachineId(),
		IP:        m.GetIp(),
		Reachable: m.GetReachable(),
		LatencyMs: m.GetLatencyMs(),
		Hostname:  m.GetHostname(),
		Kernel:    m.GetKernel(),
		Error:     m.GetError(),
	}
}

// Respuesta de POST /api/lab/reset, que viene de HardeningService.ResetLab, con una fila por VM
type labResetJSON struct {
	MachineID  string `json:"machine_id"`
	OK         bool   `json:"ok"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

type labStatusJSON struct {
	LabMode  string           `json:"lab_mode"` //Modo del laboratorio, vms o folders
	Machines []labMachineJSON `json:"machines"`
	Bastion  *labMachineJSON  `json:"bastion,omitempty"` //Bastión GrosoGW, solo informativo y ausente en modo folders
}

// Clientes gRPC hacia los tres servicios del backend
var (
	machinesClient  pb.MachinesServiceClient
	scanClient      pb.ScanServiceClient
	hardeningClient pb.HardeningServiceClient
	instanceID      = "unknown"
)

// Puerto sin TLS que solo atiende /heartbeat, para las probes de Kubernetes cuando el puerto 8080
// exige mTLS con REST_TLS_DIR, y en docker-compose no se abre
const restHealthAddr = ":8081"

// Traducción del código de error gRPC al código HTTP equivalente
func grpcToHTTP(err error) int {
	switch status.Code(err) {
	case codes.NotFound:
		return http.StatusNotFound
	case codes.InvalidArgument:
		return http.StatusBadRequest
	case codes.Unavailable:
		return http.StatusServiceUnavailable
	case codes.DeadlineExceeded:
		return http.StatusGatewayTimeout
	default:
		return http.StatusInternalServerError
	}
}

// Respuesta JSON al frontend
// backendHeader trae la cabecera x-instance-id del backend gRPC, que se reenvía como
// X-Backend-Instance para ver en el navegador qué réplica atendió la petición
func writeJSON(w http.ResponseWriter, backendHeader metadata.MD, v any) {
	if ids := backendHeader.Get("x-instance-id"); len(ids) > 0 {
		w.Header().Set("X-Backend-Instance", ids[0])
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	log.Printf("gRPC error: %v", err)
	http.Error(w, status.Convert(err).Message(), grpcToHTTP(err))
}

func machinesHandler(w http.ResponseWriter, r *http.Request) { //Ruta GET /api/machines que llama a MachinesService.ListMachines
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var header metadata.MD
	resp, err := machinesClient.ListMachines(ctx, &pb.ListMachinesRequest{}, grpc.Header(&header))
	if err != nil {
		writeError(w, err)
		return
	}
	out := []machineJSON{}
	for _, m := range resp.GetMachines() {
		out = append(out, toMachineJSON(m))
	}
	writeJSON(w, header, out)
}

func machineHandler(w http.ResponseWriter, r *http.Request) { //Ruta GET /api/machines/{id} que llama a MachinesService.GetMachine
	//Ruta POST /api/machines/{id}/release que llama a HardeningService.ReleaseMachine
	if id, action, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/machines/"), "/"); ok {
		if action != "release" {
			http.NotFound(w, r)
			return
		}
		releaseHandler(w, r, id)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var header metadata.MD
	m, err := machinesClient.GetMachine(ctx, &pb.MachineRequest{MachineId: strings.TrimPrefix(r.URL.Path, "/api/machines/")}, grpc.Header(&header))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, header, toMachineJSON(m))
}

func scanHandler(w http.ResponseWriter, r *http.Request) { //Ruta POST /api/scan/{tipo}/{id}, con tipo dlp o malware, que llama a ScanService.ScanDLP o ScanMalware
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	scanType, machineID, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/scan/"), "/") //Por ejemplo, dlp/machine_1 se separa en dlp y machine_1
	//Plazo de 30 s porque en modo vms el escaneo corre por SSH dentro de la VM y labssh puede
	//reintentar una conexión que no responde, con 5 s por intento, mientras que Nginx corta a los 60 s
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	req := &pb.MachineRequest{MachineId: machineID}
	var header metadata.MD
	var resp *pb.ScanResponse
	var err error
	switch scanType {
	case "dlp":
		resp, err = scanClient.ScanDLP(ctx, req, grpc.Header(&header))
	case "malware":
		resp, err = scanClient.ScanMalware(ctx, req, grpc.Header(&header))
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	out := scanJSON{
		MachineID: resp.GetMachineId(),
		Scanned:   resp.GetScannedFiles(),
		Detected:  resp.GetDetected(),
		Message:   resp.GetMessage(),
	}
	for _, f := range resp.GetFindings() {
		out.Findings = append(out.Findings, findingJSON{Path: f.GetPath(), SHA256: f.GetSha256(), Signature: f.GetSignature(), Detail: f.GetDetail()})
	}
	writeJSON(w, header, out)
}

// Ruta POST /api/machines/{id}/release que llama a HardeningService.ReleaseMachine
// Se quita el aislamiento de red de la VM, y machines marca la máquina como no bloqueada al
// consumir MachineReleased
func releaseHandler(w http.ResponseWriter, r *http.Request, machineID string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second) //Plazo para un comando SSH y un reintento de conexión
	defer cancel()

	var header metadata.MD
	resp, err := hardeningClient.ReleaseMachine(ctx, &pb.MachineRequest{MachineId: machineID}, grpc.Header(&header))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, header, hardeningJSON{MachineID: resp.GetMachineId(), Status: resp.GetStatus(), Message: resp.GetMessage()})
}

func hardeningHandler(w http.ResponseWriter, r *http.Request) { //Ruta POST /api/hardening/{id} que llama a HardeningService.ApplyHardening
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	//Plazo de 45 s porque en modo vms son 3 comandos SSH y la primera corrección real tarda unos 11 s
	//Nginx corta a los 60 s, su proxy_read_timeout por defecto
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	var header metadata.MD
	resp, err := hardeningClient.ApplyHardening(ctx, &pb.MachineRequest{MachineId: strings.TrimPrefix(r.URL.Path, "/api/hardening/")}, grpc.Header(&header))
	if err != nil {
		writeError(w, err)
		return
	}
	out := hardeningJSON{
		MachineID: resp.GetMachineId(),
		Status:    resp.GetStatus(),
		Message:   resp.GetMessage(),
		Score:     resp.GetScore(),
		Total:     resp.GetTotal(),
	}
	for _, c := range resp.GetControls() {
		out.Controls = append(out.Controls, controlJSON{ID: c.GetId(), Title: c.GetTitle(), PassedBefore: c.GetPassedBefore(), PassedAfter: c.GetPassedAfter(), Detail: c.GetDetail()})
	}
	writeJSON(w, header, out)
}

// Ruta GET /api/lab/status que llama a HardeningService.CheckLab
// Plazo de 15 s, porque hardening da hasta 8 s a cada VM en paralelo y una VM apagada tarda unos
// segundos en dar error
func labStatusHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	var header metadata.MD
	resp, err := hardeningClient.CheckLab(ctx, &pb.CheckLabRequest{}, grpc.Header(&header))
	if err != nil {
		writeError(w, err)
		return
	}
	out := labStatusJSON{LabMode: resp.GetLabMode(), Machines: []labMachineJSON{}}
	for _, m := range resp.GetMachines() {
		out.Machines = append(out.Machines, toLabMachineJSON(m))
	}
	if b := resp.GetBastion(); b != nil {
		bj := toLabMachineJSON(b)
		out.Bastion = &bj
	}
	writeJSON(w, header, out)
}

// Ruta POST /api/lab/reset que llama a HardeningService.ResetLab
// Plazo de 55 s, porque hardening da hasta 45 s a cada VM en paralelo y Nginx corta a los 60 s,
// así que api-rest corta antes
func labResetHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 55*time.Second)
	defer cancel()

	var header metadata.MD
	resp, err := hardeningClient.ResetLab(ctx, &pb.ResetLabRequest{}, grpc.Header(&header))
	if err != nil {
		writeError(w, err)
		return
	}
	out := struct {
		Results []labResetJSON `json:"results"`
	}{Results: []labResetJSON{}}
	for _, res := range resp.GetResults() {
		out.Results = append(out.Results, labResetJSON{MachineID: res.GetMachineId(), OK: res.GetOk(), DurationMs: res.GetDurationMs(), Error: res.GetError()})
	}
	writeJSON(w, header, out)
}

func heartbeatHandler(w http.ResponseWriter, r *http.Request) { //Respuesta de vida del traductor, consultada por las probes de Kubernetes o por Consul
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("api-rest alive"))
}

func withInstanceHeader(next http.HandlerFunc) http.HandlerFunc { //Cabecera X-Instance-Id para identificar la réplica de api-rest que respondió
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Instance-Id", instanceID)
		next(w, r)
	}
}

func main() {
	defer common.InitTelemetry("api-rest")() //Trazas, métricas y logs, solo si existe OTEL_EXPORTER_OTLP_ENDPOINT

	instanceID = common.GetEnv("INSTANCE_ID", "unknown")
	consulAddr := common.GetEnv("CONSUL_HTTP_ADDR", "") //Vacía en Kubernetes porque no se usa Consul, y docker-compose sí la define

	conn, err := common.DialGRPC(common.GetEnv("GRPC_ADDR", "haproxy:9000")) //Una sola conexión para los 3 servicios, y Nginx enruta por el nombre del servicio gRPC
	if err != nil {
		log.Fatalf("failed to create gRPC client: %v", err)
	}
	defer conn.Close()
	machinesClient = pb.NewMachinesServiceClient(conn)
	scanClient = pb.NewScanServiceClient(conn)
	hardeningClient = pb.NewHardeningServiceClient(conn)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/machines", withInstanceHeader(machinesHandler))
	mux.HandleFunc("/api/machines/", withInstanceHeader(machineHandler)) //También atiende POST /api/machines/{id}/release
	mux.HandleFunc("/api/scan/", withInstanceHeader(scanHandler))
	mux.HandleFunc("/api/hardening/", withInstanceHeader(hardeningHandler))
	mux.HandleFunc("/api/lab/status", withInstanceHeader(labStatusHandler)) //Estado de las VMs del laboratorio
	mux.HandleFunc("/api/lab/reset", withInstanceHeader(labResetHandler))   //Reinicio del laboratorio
	mux.HandleFunc("/heartbeat", withInstanceHeader(heartbeatHandler))

	check := map[string]any{ //Health check HTTP que ejecuta Consul
		"HTTP":                           "http://" + instanceID + ":8080/heartbeat",
		"Interval":                       "5s",
		"Timeout":                        "2s",
		"DeregisterCriticalServiceAfter": "1m",
	}
	if err := common.RegisterWithConsul(consulAddr, instanceID, "api-rest", 8080, check); err != nil {
		log.Printf("WARNING: %v", err) //No es fatal porque el servicio funciona, aunque los gateways no lo verán
	}

	//otelhttp abre el primer span de la traza en cada petición REST, por ejemplo "GET /api/machines"
	//La traza continúa en las llamadas gRPC porque DialGRPC usa otelgrpc, y también se generan las
	//métricas http.server
	tracedMux := otelhttp.NewHandler(mux, "api-rest",
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method + " " + r.URL.Path }))
	srv := &http.Server{Addr: ":8080", Handler: tracedMux}

	//mTLS en el REST interno entre Nginx y api-rest, solo en Kubernetes cuando existe REST_TLS_DIR
	//El puerto 8080 pasa a ser HTTPS y exige el certificado de Nginx firmado por la CA
	restTLSDir := common.GetEnv("REST_TLS_DIR", "")
	var healthSrv *http.Server
	if restTLSDir != "" {
		tlsConfig, err := common.LoadServerTLSConfig(restTLSDir)
		if err != nil {
			log.Fatalf("REST mTLS setup failed: %v", err)
		}
		srv.TLSConfig = tlsConfig

		//Las probes httpGet de Kubernetes no presentan certificado, así que /heartbeat se sirve sin TLS
		//en un servidor aparte, igual que el puerto 50052 de los backends gRPC
		healthMux := http.NewServeMux()
		healthMux.HandleFunc("/heartbeat", withInstanceHeader(heartbeatHandler))
		healthSrv = &http.Server{Addr: restHealthAddr, Handler: healthMux}
		go func() {
			if err := healthSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}()
		log.Printf("REST mTLS enabled (certs in %s); plaintext /heartbeat on %s", restTLSDir, restHealthAddr)
	}

	//Apagado ordenado, al recibir SIGTERM la réplica se da de baja en Consul antes de terminar
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down %s", instanceID)
		common.DeregisterFromConsul(consulAddr, instanceID)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		if healthSrv != nil {
			healthSrv.Shutdown(ctx)
		}
	}()

	log.Printf("api-rest [%s] listening on :8080", instanceID)
	if restTLSDir != "" {
		err = srv.ListenAndServeTLS("", "") //Los certificados ya están en srv.TLSConfig
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
