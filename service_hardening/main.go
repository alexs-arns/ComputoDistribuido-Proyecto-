package main

import (
	"context"       //Contexto de cada llamada gRPC
	"encoding/json" //Lectura y escritura de JSON
	"fmt"           //Formato de cadenas y errores
	"log"           //Mensajes en el log
	"os"            //Lectura y escritura de archivos
	"os/signal"     //Apagado ordenado del consumidor de remediación
	"path/filepath" //Construcción de rutas de archivos
	"strings"       //Lista de controles que siguen fallando
	"syscall"       //Señales SIGINT y SIGTERM
	"time"          //Plazos de las llamadas y fecha de los eventos

	"github.com/google/uuid"        //Identificador único de cada evento
	"github.com/segmentio/kafka-go" //Productores y consumidor de Kafka
	"go.opentelemetry.io/otel"      //Trazas
	"google.golang.org/grpc"        //Servidor gRPC
	"google.golang.org/grpc/codes"  //Códigos de error de gRPC
	"google.golang.org/grpc/status" //Errores gRPC con código y mensaje

	"c2/common"       //Código compartido entre servicios
	"c2/events"       //Tópicos y eventos de Kafka
	"c2/kafkax"       //Creación de tópicos, publicación y consumo en Kafka
	"c2/labssh"       //Conexión SSH a las VMs del laboratorio a través del bastión
	pb "c2/proto_gen" //Código generado desde api/c2.proto
)

const grpcPort = 50051

type SystemConfig struct { //Estructura del archivo config.json de cada máquina
	MachineID    string `json:"machine_id"`
	OS           string `json:"os"`
	Antivirus    string `json:"antivirus"`
	Firewall     string `json:"firewall"`
	SSHRootLogin string `json:"ssh_root_login"`
	AutoUpdate   string `json:"auto_update"`
}

func applyHardeningPolicy(machineID string) (bool, string, error) { //Lectura, evaluación y corrección del archivo config.json
	configPath := filepath.Join("/app/data", machineID, "config.json") //Ruta al archivo config.json de la máquina
	fileData, err := os.ReadFile(configPath)                           //Se lee el contenido del archivo
	if err != nil {
		return false, "", fmt.Errorf("no se pudo leer config.json: %v", err)
	}

	var config SystemConfig
	if err := json.Unmarshal(fileData, &config); err != nil { //Se decodifica el JSON en la estructura SystemConfig
		return false, "", fmt.Errorf("error parseando json: %v", err)
	}

	modificado := false //Indica si se corrigió algún valor de la política
	if config.Antivirus != "Enabled" {
		config.Antivirus = "Enabled"
		modificado = true
	}
	if config.Firewall != "Active" {
		config.Firewall = "Active"
		modificado = true
	}
	if config.SSHRootLogin != "Disabled" {
		config.SSHRootLogin = "Disabled"
		modificado = true
	}
	if config.AutoUpdate != "Enabled" {
		config.AutoUpdate = "Enabled"
		modificado = true
	}

	if modificado { //Si se corrigió algún valor se reescribe el archivo
		newData, err := json.MarshalIndent(config, "", "  ") //Codificación a JSON de la configuración corregida
		if err != nil {
			return false, "", fmt.Errorf("error serializando el nuevo json: %v", err)
		}

		if err := os.WriteFile(configPath, newData, 0644); err != nil { //Se guarda con permisos 644, lectura y escritura para el propietario y solo lectura para los demás
			return false, "", fmt.Errorf("error guardando config.json: %v", err)
		}
		return true, "Hardening aplicado: Se corrigieron vulnerabilidades en la configuración.", nil
	}

	return false, "Hardening auditado: El sistema ya cumple con la política de seguridad.", nil
}

var tracer = otel.Tracer("c2/hardening") //Trazas del servicio

// Servidor gRPC de HardeningService, definido en api/c2.proto
type hardeningServer struct {
	pb.UnimplementedHardeningServiceServer                          //Respuesta "not implemented" para los RPC sin implementación
	machines                               pb.MachinesServiceClient //Cliente gRPC hacia machines, usado para validar la máquina
	hardeningEvents                        *kafka.Writer            //Productor del tópico hardening.applied
	responseActions                        *kafka.Writer            //Productor del tópico response.actions
	instanceID                             string                   //Nombre de la réplica que publica los eventos
	lab                                    *labssh.Client           //Cliente del laboratorio, nulo en modo folders o sin configuración
	labErr                                 error                    //Motivo por el que el cliente del laboratorio no está disponible
}

func (s *hardeningServer) ApplyHardening(ctx context.Context, req *pb.MachineRequest) (*pb.HardeningResponse, error) {
	machineID := req.GetMachineId()
	if machineID == "" {
		return nil, status.Error(codes.InvalidArgument, "machine_id required")
	}

	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	//Se valida con machines que la máquina exista antes de tocar archivos, lo que evita rutas como "../"
	if _, err := s.machines.GetMachine(callCtx, &pb.MachineRequest{MachineId: machineID}); err != nil {
		return nil, err //Se reenvía el error de machines sin cambios, por ejemplo NotFound
	}

	//En modo vms se aplican los 9 controles por SSH en la VM
	if labssh.Enabled() {
		return s.applyHardeningLab(ctx, machineID)
	}

	//Aplicación de la política en config.json
	_, span := tracer.Start(ctx, "applyHardeningPolicy")  //Span del trabajo local sobre config.json
	modified, msg, err := applyHardeningPolicy(machineID) //Se aplica la política y se guarda el mensaje del resultado
	common.EndSpan(span, err)
	if err != nil {
		common.LogError(ctx, "Error aplicando hardening a %s: %v", machineID, err)
		return nil, status.Error(codes.Internal, "Error interno procesando archivo de configuración")
	}

	//Se publica el evento en Kafka y machines lo consume para guardar el estado en PostgreSQL
	evt := events.HardeningApplied{
		EventID:         uuid.NewString(),
		MachineID:       machineID,
		HardeningStatus: "OK",
		Modified:        modified,
		InstanceID:      s.instanceID,
		CreatedAt:       time.Now().UTC(),
	}
	if err := kafkax.Publish(callCtx, s.hardeningEvents, machineID, "HardeningApplied", evt); err != nil { //La llave del mensaje es el machine_id
		common.LogError(ctx, "Error publicando el evento de hardening de %s: %v", machineID, err)
		return nil, status.Errorf(codes.Unavailable, "could not publish event: %v", err)
	}
	common.LogInfo(ctx, "published %s event %s for %s", events.TopicHardeningApplied, evt.EventID, machineID)

	return &pb.HardeningResponse{
		MachineId: machineID,
		Status:    "OK",
		Message:   msg,
	}, nil
}

// Aplicación de los 9 controles en una VM del laboratorio con controls.sh
// Se revisa, se corrige y se vuelve a revisar, y se publica HardeningApplied con el puntaje
// El estado queda en OK solo cuando pasan los 9 controles
func (s *hardeningServer) applyHardeningLab(ctx context.Context, machineID string) (*pb.HardeningResponse, error) {
	if s.lab == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "LAB_MODE=vms, pero el laboratorio no está configurado: %v", s.labErr)
	}
	res, err := s.lab.Harden(ctx, machineID) //La IP se obtiene del inventario de labssh, nunca de la petición
	if err != nil {
		common.LogError(ctx, "Error aplicando hardening a %s: %v", machineID, err)
		return nil, err //El error ya tiene código gRPC (Unavailable, NotFound o Internal)
	}

	hardeningStatus := "FAIL"
	if res.AllPassed() {
		hardeningStatus = "OK"
	}
	var msg string
	if !res.Modified {
		msg = fmt.Sprintf("Ya cumplía la política (%d/%d)", res.Score, res.Total)
	} else {
		msg = fmt.Sprintf("Hardening aplicado: %d/%d → %d/%d", res.ScoreBefore, res.Total, res.Score, res.Total)
	}
	if !res.AllPassed() {
		var failing []string
		for _, c := range res.Controls {
			if !c.After {
				failing = append(failing, c.ID)
			}
		}
		msg += ". Siguen fallando: " + strings.Join(failing, ", ")
	}
	if res.ApplyErr != nil {
		msg += " (la corrección terminó con errores: ver el log de hardening)"
	}

	controls := make([]*pb.ControlResult, 0, len(res.Controls))
	for _, c := range res.Controls {
		controls = append(controls, &pb.ControlResult{Id: c.ID, Title: c.Title, PassedBefore: c.Before, PassedAfter: c.After, Detail: c.Detail})
	}

	//Se publica el evento con el puntaje para que machines guarde el estado, el puntaje y el total
	//Se usa un plazo propio porque el SSH pudo consumir buena parte del plazo de la llamada
	pubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	evt := events.HardeningApplied{
		EventID:         uuid.NewString(),
		MachineID:       machineID,
		HardeningStatus: hardeningStatus,
		Modified:        res.Modified,
		Score:           res.Score,
		Total:           res.Total,
		InstanceID:      s.instanceID,
		CreatedAt:       time.Now().UTC(),
	}
	if err := kafkax.Publish(pubCtx, s.hardeningEvents, machineID, "HardeningApplied", evt); err != nil {
		common.LogError(ctx, "Error publicando el evento de hardening de %s: %v", machineID, err)
		return nil, status.Errorf(codes.Unavailable, "could not publish event: %v", err)
	}
	common.LogInfo(ctx, "published %s event %s for %s (%d/%d → %d/%d)", events.TopicHardeningApplied, evt.EventID, machineID,
		res.ScoreBefore, res.Total, res.Score, res.Total)

	return &pb.HardeningResponse{
		MachineId: machineID,
		Status:    hardeningStatus,
		Message:   msg,
		Controls:  controls,
		Score:     int32(res.Score),
		Total:     int32(res.Total),
	}, nil
}

// Reinicio de todas las VMs del inventario a su escenario inicial, en paralelo
// labssh.ResetAll usa una goroutine por VM con 45 s cada una, y controls.sh reset también quita
// el aislamiento y vacía la cuarentena
// Por cada VM reiniciada se publica LabReset en response.actions con el machine_id como llave, y
// machines deja su fila en FAIL 0/9, sin datos confidenciales y sin aislar
// Si una VM falla, por ejemplo por estar apagada, las demás se reinician igual y la respuesta
// trae el resultado de cada una
func (s *hardeningServer) ResetLab(ctx context.Context, _ *pb.ResetLabRequest) (*pb.ResetLabResponse, error) {
	if !labssh.Enabled() {
		return nil, status.Error(codes.FailedPrecondition, "ResetLab solo funciona con LAB_MODE=vms (en modo folders: make reset_demo)")
	}
	if s.lab == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "LAB_MODE=vms, pero el laboratorio no está configurado: %v", s.labErr)
	}
	resp := &pb.ResetLabResponse{}
	for _, r := range s.lab.ResetAll(ctx, 45*time.Second) {
		res := &pb.ResetLabResult{MachineId: r.MachineID, Ok: r.OK, DurationMs: r.Duration.Milliseconds()}
		if !r.OK {
			res.Error = status.Convert(r.Err).Message()
			common.LogError(ctx, "ResetLab: %s no se pudo reiniciar: %v", r.MachineID, r.Err)
			resp.Results = append(resp.Results, res)
			continue
		}
		evt := events.LabReset{
			EventID:    uuid.NewString(),
			MachineID:  r.MachineID,
			Scenario:   r.Scenario,
			Total:      len(labssh.ControlOrder),
			InstanceID: s.instanceID,
			CreatedAt:  time.Now().UTC(),
		}
		pubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err := kafkax.Publish(pubCtx, s.responseActions, r.MachineID, events.EventLabReset, evt)
		cancel()
		if err != nil { //La VM quedó reiniciada pero el evento no llegó a Kafka, así que se reporta como fallo
			res.Ok = false
			res.Error = fmt.Sprintf("la VM se reinició, pero no se pudo publicar LabReset: %v", err)
			common.LogError(ctx, "ResetLab: %s", res.Error)
		} else {
			common.LogInfo(ctx, "published %s %s event %s for %s (%s, %d ms)", events.TopicResponseActions, events.EventLabReset,
				evt.EventID, r.MachineID, r.Scenario, res.DurationMs)
		}
		resp.Results = append(resp.Results, res)
	}
	return resp, nil
}

//-------------------- Respuesta a malware --------------------

// Antigüedad máxima de un MalwareScanCompleted para contener la máquina
// Los eventos más viejos solo se registran, así no se contiene por eventos atrasados, por ejemplo
// cuando el grupo remediation-service se crea y Kafka le entrega el tópico desde el principio
// Una reentrega normal de Kafka, como la de un Pod que se cayó a la mitad, llega en segundos
const maxEventAge = 10 * time.Minute

// Handler del grupo remediation-service con coreografía por eventos
// scan publica que detectó malware en una máquina sin saber quién reacciona, y aquí la réplica
// dueña de la partición de esa máquina pone los archivos en cuarentena con contain.sh, aísla la VM
// con isolate.sh y publica IncidentContained en response.actions
// machines consume ese evento y marca la máquina como bloqueada
// Kafka entrega cada mensaje al menos una vez, y repetirlo no hace daño porque contain.sh ya no
// encuentra el archivo e isolate.sh no duplica las reglas
func (s *hardeningServer) remediate(ctx context.Context, msg kafka.Message) error {
	var evt events.MalwareScanCompleted
	if err := json.Unmarshal(msg.Value, &evt); err != nil {
		common.LogError(ctx, "[%s] remediation: evento inválido (offset=%d), se ignora: %v", s.instanceID, msg.Offset, err)
		return nil //Un evento mal formado no se corrige con reintentos
	}
	if !evt.IsMalicious {
		return nil //Escaneo limpio sin nada que contener
	}
	if _, ok := s.lab.Inventory().Lookup(evt.MachineID); !ok {
		return nil //La máquina no es una VM del laboratorio, por ejemplo machine_1 del modo folders
	}
	if !labssh.AutoContain() {
		common.LogInfo(ctx, "[%s] remediation: malware en %s, pero AUTO_CONTAIN=false: no se contiene", s.instanceID, evt.MachineID)
		return nil
	}
	if age := time.Since(evt.CreatedAt); age > maxEventAge {
		common.LogInfo(ctx, "[%s] remediation: evento %s de %s ignorado (tiene %v; máximo %v)", s.instanceID, evt.EventID,
			evt.MachineID, age.Round(time.Second), maxEventAge)
		return nil
	}

	hits := make([]labssh.MalwareHit, 0, len(evt.Findings))
	for _, f := range evt.Findings {
		hits = append(hits, labssh.MalwareHit{Path: f.Path, SHA256: f.SHA256, Signature: f.Signature})
	}
	//Plazo de 60 s por intento, y Consume reintenta hasta 3 veces si se devuelve un error
	sshCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	res, err := s.lab.Contain(sshCtx, evt.MachineID, evt.EventID, hits) //Cuarentena en /var/quarantine/c2/<event_id>/ y aislamiento de red
	if err != nil {
		return fmt.Errorf("contener %s: %w", evt.MachineID, err)
	}
	for _, skip := range res.Skipped {
		common.LogInfo(ctx, "[%s] remediation: %s: no se movió %s", s.instanceID, evt.MachineID, skip)
	}

	out := events.IncidentContained{
		EventID:       uuid.NewString(),
		MachineID:     evt.MachineID,
		SourceEventID: evt.EventID,
		Quarantined:   append([]string{}, res.Quarantined...), //Lista vacía en lugar de null en el JSON
		Isolated:      res.Isolated,
		InstanceID:    s.instanceID,
		CreatedAt:     time.Now().UTC(),
	}
	if err := kafkax.Publish(ctx, s.responseActions, evt.MachineID, events.EventIncidentContained, out); err != nil {
		return fmt.Errorf("publicar IncidentContained de %s: %w", evt.MachineID, err) //Se reintenta todo el proceso porque es idempotente
	}
	common.LogInfo(ctx, "[%s] published %s %s event %s for %s (cuarentena: %d, aislada: %v, origen %s)", s.instanceID,
		events.TopicResponseActions, events.EventIncidentContained, out.EventID, evt.MachineID, len(out.Quarantined), out.Isolated, evt.EventID)
	return nil
}

// Liberación de una VM aislada con release.sh y publicación de MachineReleased, con lo que
// machines la marca como no bloqueada
// Los archivos en cuarentena no se restauran y se conservan como evidencia
func (s *hardeningServer) ReleaseMachine(ctx context.Context, req *pb.MachineRequest) (*pb.HardeningResponse, error) {
	machineID := req.GetMachineId()
	if machineID == "" {
		return nil, status.Error(codes.InvalidArgument, "machine_id required")
	}
	if !labssh.Enabled() {
		return nil, status.Error(codes.FailedPrecondition, "ReleaseMachine solo funciona con LAB_MODE=vms")
	}
	if s.lab == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "LAB_MODE=vms, pero el laboratorio no está configurado: %v", s.labErr)
	}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := s.machines.GetMachine(callCtx, &pb.MachineRequest{MachineId: machineID}); err != nil {
		return nil, err
	}
	if err := s.lab.Release(ctx, machineID); err != nil {
		common.LogError(ctx, "Error liberando %s: %v", machineID, err)
		return nil, err
	}

	evt := events.MachineReleased{EventID: uuid.NewString(), MachineID: machineID, InstanceID: s.instanceID, CreatedAt: time.Now().UTC()}
	pubCtx, cancelPub := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelPub()
	if err := kafkax.Publish(pubCtx, s.responseActions, machineID, events.EventMachineReleased, evt); err != nil {
		common.LogError(ctx, "Error publicando MachineReleased de %s: %v", machineID, err)
		return nil, status.Errorf(codes.Unavailable, "la VM se liberó, pero no se pudo publicar el evento: %v", err)
	}
	common.LogInfo(ctx, "published %s %s event %s for %s", events.TopicResponseActions, events.EventMachineReleased, evt.EventID, machineID)

	return &pb.HardeningResponse{
		MachineId: machineID,
		Status:    "OK",
		Message:   fmt.Sprintf("%s liberada: vuelve a tener red. Los archivos en cuarentena se conservan en /var/quarantine/c2.", machineID),
	}, nil
}

// Revisión de la conexión SSH con cada VM del inventario, con info.sh en todas a la vez
// Una VM apagada marca error en su fila sin bloquear a las demás
// En modo folders se responde el modo folders con la lista vacía, por lo que el frontend puede
// llamarlo siempre
func (s *hardeningServer) CheckLab(ctx context.Context, _ *pb.CheckLabRequest) (*pb.CheckLabResponse, error) {
	resp := &pb.CheckLabResponse{LabMode: labssh.Mode()}
	if !labssh.Enabled() {
		return resp, nil
	}
	if s.lab == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "LAB_MODE=vms, pero el laboratorio no está configurado: %v", s.labErr)
	}
	//Revisión del bastión en paralelo con las VMs, para la fila informativa del dashboard
	bastionCh := make(chan labssh.MachineStatus, 1)
	go func() { bastionCh <- s.lab.CheckBastion(ctx, 8*time.Second) }()
	for _, st := range s.lab.CheckAll(ctx, 8*time.Second) { //Plazo de 8 s por VM, menor a los 15 s que espera api-rest
		m := &pb.LabMachineStatus{
			MachineId: st.MachineID,
			Ip:        st.IP, //IP tomada del inventario, nunca de la petición
			Reachable: st.Reachable,
			LatencyMs: st.Latency.Milliseconds(),
			Hostname:  st.Hostname,
			Kernel:    st.Kernel,
		}
		if st.Err != nil {
			m.Error = status.Convert(st.Err).Message() //Mensaje del error, por ejemplo "groso2 no responde por SSH"
			common.LogError(ctx, "CheckLab: %s (%s) no responde: %v", st.MachineID, st.IP, st.Err)
		}
		resp.Machines = append(resp.Machines, m)
	}
	b := <-bastionCh //Resultado del bastión, revisado en paralelo con las VMs
	resp.Bastion = &pb.LabMachineStatus{MachineId: b.MachineID, Ip: b.IP, Reachable: b.Reachable, LatencyMs: b.Latency.Milliseconds()}
	if b.Err != nil {
		resp.Bastion.Error = b.Err.Error()
		common.LogError(ctx, "CheckLab: el bastión %s no responde: %v", b.MachineID, b.Err)
	}
	return resp, nil
}

func main() {
	defer common.InitTelemetry("hardening")() //Trazas, métricas y logs, solo si existe OTEL_EXPORTER_OTLP_ENDPOINT

	//Las llamadas a machines pasan por el balanceador, que las reparte entre las réplicas
	conn, err := common.DialGRPC(common.GetEnv("MACHINES_GRPC_ADDR", "haproxy:9000"))
	if err != nil {
		log.Fatalf("failed to create machines client: %v", err)
	}
	defer conn.Close()

	//Creación de los tópicos de Kafka si no existen y de los productores de hardening.applied y response.actions
	broker := common.GetEnv("KAFKA_BROKER", "kafka:9092")
	if err := kafkax.EnsureTopics(broker, events.AllTopics, events.Partitions); err != nil {
		log.Fatalf("ensure topics: %v", err)
	}
	hardeningEvents := kafkax.NewWriter([]string{broker}, events.TopicHardeningApplied)
	defer hardeningEvents.Close()
	responseActions := kafkax.NewWriter([]string{broker}, events.TopicResponseActions)
	defer responseActions.Close()

	//En modo vms se cargan el inventario, las firmas, las huellas y la llave desde /etc/c2/lab
	//Si falta algo el servicio no se detiene y ApplyHardening en carpetas sigue funcionando
	//CheckLab responde FailedPrecondition con el motivo, que también queda en el log al arrancar
	var lab *labssh.Client
	var labErr error
	if labssh.Enabled() {
		if lab, labErr = labssh.New(labssh.ConfigFromEnv()); labErr != nil {
			log.Printf("ERROR: LAB_MODE=vms, pero no se pudo cargar el laboratorio: %v", labErr)
		} else {
			defer lab.Close()
			log.Printf("LAB_MODE=vms: laboratorio cargado (bastión %s, máquinas %v)", lab.Inventory().Bastion.Address, lab.Inventory().IDs())
		}
	}

	srv := &hardeningServer{
		machines:        pb.NewMachinesServiceClient(conn),
		hardeningEvents: hardeningEvents,
		responseActions: responseActions,
		instanceID:      common.GetEnv("INSTANCE_ID", "unknown"),
		lab:             lab,
		labErr:          labErr,
	}

	//Consumidor de scan.malware.completed en el grupo remediation-service
	//Las 3 réplicas están en el mismo grupo, así que cada evento lo procesa una sola, la dueña de la
	//partición de esa máquina, y si esa réplica se cae Kafka le pasa la partición a otra
	//Al recibir SIGTERM el consumidor sale del grupo antes de terminar, igual que en machines
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	consumerDone := make(chan struct{})
	if lab != nil {
		go func() {
			defer close(consumerDone)
			if err := kafkax.Consume(ctx, []string{broker}, []string{events.TopicMalwareScanCompleted}, events.GroupRemediation, srv.remediate); err != nil {
				log.Fatalf("kafka consumer (remediation): %v", err)
			}
		}()
	} else {
		close(consumerDone) //En modo folders o sin laboratorio no hay nada que contener
	}

	common.ServeGRPC("hardening", grpcPort, func(s *grpc.Server) {
		pb.RegisterHardeningServiceServer(s, srv)
	})
	<-consumerDone //Se espera a que el consumidor salga del grupo para que Kafka reparta sus particiones de inmediato
}
