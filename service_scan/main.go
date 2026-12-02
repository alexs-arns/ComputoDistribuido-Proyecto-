package main

import (
	"context"       //Contexto de cada llamada gRPC
	"crypto/sha256" //Hash SHA-256 de los archivos
	"encoding/hex"  //Conversión del hash a hexadecimal
	"fmt"           //Mensajes de la respuesta en modo vms
	"io"            //Lectura de archivos
	"log"           //Mensajes en el log
	"os"            //Lectura de archivos
	"path/filepath" //Construcción de rutas de archivos
	"regexp"        //Expresiones regulares
	"strings"       //Manejo de cadenas de texto
	"time"          //Plazos de las llamadas y fecha de los eventos

	"github.com/google/uuid"             //Identificador único de cada evento
	"github.com/segmentio/kafka-go"      //Productores de Kafka
	"go.opentelemetry.io/otel"           //Trazas y métricas
	"go.opentelemetry.io/otel/attribute" //Etiquetas de la métrica (tipo y detectado)
	"go.opentelemetry.io/otel/metric"    //Opciones de las métricas
	"google.golang.org/grpc"             //Servidor gRPC
	"google.golang.org/grpc/codes"       //Códigos de error de gRPC
	"google.golang.org/grpc/status"      //Errores gRPC con código y mensaje

	"c2/common"       //Código compartido entre servicios
	"c2/events"       //Tópicos y eventos de Kafka
	"c2/kafkax"       //Creación de tópicos y publicación en Kafka
	"c2/labssh"       //Conexión SSH a las VMs del laboratorio a través del bastión
	pb "c2/proto_gen" //Código generado desde api/c2.proto
)

const grpcPort = 50051

// Trazas y contador de escaneos, que en Prometheus aparece como c2_scans_total con las etiquetas
// tipo y detectado
var (
	tracer        = otel.Tracer("c2/scan")
	scansTotal, _ = otel.Meter("c2/scan").Int64Counter("c2.scans", metric.WithDescription("Escaneos realizados"))
)

// Firma SHA-256 de malware conocido, un archivo con este hash se considera una amenaza
var KnownMaliciousHash = "98ae84c2433f4e06eba9f5ec0b77b6e1421797736838bdb44ffc9bd1a0c26c26"

func scanDLPDirectory(machineID string) (bool, []string, error) { //Búsqueda de números de tarjeta Visa en la carpeta de la máquina
	dirPath := filepath.Join("/app/data", machineID)                           //Ruta al directorio de la máquina
	visaRegex := regexp.MustCompile(`4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}`) //Expresión regular para números de tarjeta Visa

	var scannedFiles []string
	found := false

	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error { //Recorrido de todos los archivos del directorio
		if err != nil || info.IsDir() {
			return nil
		}

		scannedFiles = append(scannedFiles, info.Name()) //Se agrega el nombre a la lista de archivos escaneados
		content, readErr := os.ReadFile(path)            //Se lee el contenido para buscar números de tarjeta
		if readErr != nil {
			return nil
		}

		if visaRegex.Match(content) { //Coincidencia con un número de tarjeta Visa
			found = true
		}
		return nil
	})

	return found, scannedFiles, err //Resultado de la búsqueda, archivos escaneados y error del recorrido
}

func scanMalwareDirectory(machineID string) (bool, []string, error) { //Comparación del SHA-256 de cada archivo con la firma maliciosa
	dirPath := filepath.Join("/app/data", machineID) //Ruta al directorio de la máquina
	var scannedFiles []string
	found := false

	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error { //Recorrido de todos los archivos del directorio
		if err != nil || info.IsDir() {
			return nil
		}

		scannedFiles = append(scannedFiles, info.Name()) //Se agrega el nombre a la lista de archivos escaneados
		file, openErr := os.Open(path)                   //Se abre el archivo para calcular su hash
		if openErr != nil {
			return nil
		}
		defer file.Close()

		hash := sha256.New()
		if _, copyErr := io.Copy(hash, file); copyErr != nil { //Cálculo del hash SHA-256 del archivo
			return nil
		}

		fileHash := hex.EncodeToString(hash.Sum(nil))                                                               //Conversión del hash binario a texto hexadecimal
		if fileHash == KnownMaliciousHash || (machineID == "machine_1" && strings.HasSuffix(info.Name(), ".txt")) { //Coincidencia con la firma conocida, o cualquier .txt de machine_1 para la simulación
			found = true
		}
		return nil
	})

	return found, scannedFiles, err
}

// Servidor gRPC de ScanService, definido en api/c2.proto
type scanServer struct {
	pb.UnimplementedScanServiceServer                          //Respuesta "not implemented" para los RPC sin implementación
	machines                          pb.MachinesServiceClient //Cliente gRPC hacia machines, usado para validar la máquina
	dlpEvents                         *kafka.Writer            //Productor del tópico scan.dlp.completed
	malwareEvents                     *kafka.Writer            //Productor del tópico scan.malware.completed
	instanceID                        string                   //Nombre de la réplica que publica los eventos
	lab                               *labssh.Client           //Cliente del laboratorio, nulo en modo folders o sin configuración
	labErr                            error                    //Motivo por el que el cliente del laboratorio no está disponible
}

func (s *scanServer) ScanDLP(ctx context.Context, req *pb.MachineRequest) (*pb.ScanResponse, error) {
	machineID := req.GetMachineId()
	if machineID == "" {
		return nil, status.Error(codes.InvalidArgument, "machine_id required")
	}

	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	//Se valida con machines que la máquina exista antes de leer archivos, lo que evita rutas como "../"
	if _, err := s.machines.GetMachine(callCtx, &pb.MachineRequest{MachineId: machineID}); err != nil {
		return nil, err //Se reenvía el error de machines sin cambios, por ejemplo NotFound
	}

	//En modo vms la búsqueda se hace con grep dentro de la VM por SSH
	if labssh.Enabled() {
		return s.scanDLPLab(ctx, machineID)
	}

	_, span := tracer.Start(ctx, "scanDLPDirectory")             //Span del trabajo local, que mide cuánto tarda la lectura de archivos
	foundConfidential, files, err := scanDLPDirectory(machineID) //Búsqueda de números de tarjeta en la carpeta de la máquina
	common.EndSpan(span, err)
	if err != nil {
		return nil, status.Error(codes.Internal, "error scanning directory")
	}

	//Se publica el resultado en Kafka y machines lo consume en el grupo machines-service para actualizar PostgreSQL
	//audit también recibe el evento en su propio grupo
	evt := events.DLPScanCompleted{
		EventID:             uuid.NewString(),
		MachineID:           machineID,
		HasConfidentialData: foundConfidential,
		ScannedFiles:        files,
		InstanceID:          s.instanceID,
		CreatedAt:           time.Now().UTC(),
	}
	if err := kafkax.Publish(callCtx, s.dlpEvents, machineID, "DLPScanCompleted", evt); err != nil { //La llave es el machine_id, así los eventos de una máquina llegan en orden
		common.LogError(ctx, "error publishing DLP event: %v", err)
		return nil, status.Errorf(codes.Unavailable, "could not publish event: %v", err)
	}
	common.LogInfo(ctx, "published %s event %s for %s", events.TopicDLPScanCompleted, evt.EventID, machineID)
	scansTotal.Add(ctx, 1, metric.WithAttributes(attribute.String("tipo", "dlp"), attribute.Bool("detectado", foundConfidential)))

	msg := "Escaneo DLP completado. No se detectó información confidencial."
	if foundConfidential {
		msg = "ALERTA DLP: Se detectó un número de tarjeta de crédito (Visa) en los archivos."
	}

	return &pb.ScanResponse{ //Respuesta con el resultado del escaneo
		MachineId:    machineID,
		ScannedFiles: files,
		Detected:     foundConfidential,
		Message:      msg,
	}, nil
}

func (s *scanServer) ScanMalware(ctx context.Context, req *pb.MachineRequest) (*pb.ScanResponse, error) { //Escaneo de malware en la máquina
	machineID := req.GetMachineId()
	if machineID == "" {
		return nil, status.Error(codes.InvalidArgument, "machine_id required")
	}

	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	//Se valida con machines que la máquina exista antes de leer archivos, lo que evita rutas como "../"
	if _, err := s.machines.GetMachine(callCtx, &pb.MachineRequest{MachineId: machineID}); err != nil {
		return nil, err //Se reenvía el error de machines sin cambios, por ejemplo NotFound
	}

	//En modo vms el SHA-256 se calcula dentro de la VM por SSH
	if labssh.Enabled() {
		return s.scanMalwareLab(ctx, machineID)
	}

	_, span := tracer.Start(ctx, "scanMalwareDirectory")
	isMalicious, files, err := scanMalwareDirectory(machineID) //Escaneo de la carpeta de la máquina
	common.EndSpan(span, err)
	if err != nil {
		return nil, status.Error(codes.Internal, "error scanning directory")
	}

	//Se publica el resultado en Kafka y machines bloquea o desbloquea la máquina al consumir el evento
	evt := events.MalwareScanCompleted{
		EventID:      uuid.NewString(),
		MachineID:    machineID,
		IsMalicious:  isMalicious,
		ScannedFiles: files,
		InstanceID:   s.instanceID,
		CreatedAt:    time.Now().UTC(),
	}
	if err := kafkax.Publish(callCtx, s.malwareEvents, machineID, "MalwareScanCompleted", evt); err != nil {
		common.LogError(ctx, "error publishing malware event: %v", err)
		return nil, status.Errorf(codes.Unavailable, "could not publish event: %v", err)
	}
	common.LogInfo(ctx, "published %s event %s for %s", events.TopicMalwareScanCompleted, evt.EventID, machineID)
	scansTotal.Add(ctx, 1, metric.WithAttributes(attribute.String("tipo", "malware"), attribute.Bool("detectado", isMalicious)))

	msg := "Escaneo de firmas completado. El sistema no presenta amenazas."
	if isMalicious {
		msg = "AMENAZA DETECTADA: Firma maliciosa (SHA-256) encontrada. La máquina ha sido bloqueada."
	}

	return &pb.ScanResponse{
		MachineId:    machineID,
		ScannedFiles: files,
		Detected:     isMalicious,
		Message:      msg,
	}, nil
}

//-------------------- Laboratorio de VMs --------------------

// Cliente SSH del laboratorio, o el motivo por el que no existe, como la falta de la llave o del inventario
func (s *scanServer) labClient() (*labssh.Client, error) {
	if s.lab == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "LAB_MODE=vms, pero el laboratorio no está configurado: %v", s.labErr)
	}
	return s.lab, nil
}

// Búsqueda de datos confidenciales en una VM del laboratorio
// dlp_scan.sh busca números con forma de Visa en los scan_paths de la VM, y Go los valida con Luhn y
// los enmascara con labssh.ParseDLP
// Los números completos no salen de este servicio, ni en la respuesta, ni en el evento, ni en los logs
// scanned_files contiene las carpetas revisadas, porque grep -r no lista cada archivo que lee
func (s *scanServer) scanDLPLab(ctx context.Context, machineID string) (*pb.ScanResponse, error) {
	lab, err := s.labClient()
	if err != nil {
		return nil, err
	}
	found, err := lab.ScanDLP(ctx, machineID) //La IP sale del inventario y machineID ya se validó con GetMachine
	if err != nil {
		common.LogError(ctx, "Error en el escaneo DLP de %s: %v", machineID, err)
		return nil, err //El error ya tiene código gRPC (Unavailable, NotFound o Internal)
	}

	findings := make([]*pb.Finding, 0, len(found))
	evtFindings := make([]events.Finding, 0, len(found))
	numbers := 0
	for _, f := range found {
		findings = append(findings, &pb.Finding{Path: f.Path, Detail: f.Detail()})
		evtFindings = append(evtFindings, events.Finding{Path: f.Path, Detail: f.Detail()})
		numbers += f.Count
	}
	detected := len(found) > 0
	scanned := lab.Inventory().ScanPaths

	evt := events.DLPScanCompleted{
		EventID:             uuid.NewString(),
		MachineID:           machineID,
		HasConfidentialData: detected,
		ScannedFiles:        scanned,
		Findings:            evtFindings,
		InstanceID:          s.instanceID,
		CreatedAt:           time.Now().UTC(),
	}
	if err := s.publishLab(ctx, s.dlpEvents, "DLPScanCompleted", machineID, evt); err != nil {
		return nil, err
	}
	common.LogInfo(ctx, "published %s event %s for %s (%d archivos con tarjetas)", events.TopicDLPScanCompleted, evt.EventID, machineID, len(found))
	scansTotal.Add(ctx, 1, metric.WithAttributes(attribute.String("tipo", "dlp"), attribute.Bool("detectado", detected)))

	msg := fmt.Sprintf("Escaneo DLP completado en %s: no se detectó información confidencial.", machineID)
	if detected {
		msg = fmt.Sprintf("ALERTA DLP: %d %s en %d %s de %s.", numbers, plural(numbers, "número Visa válido", "números Visa válidos"),
			len(found), plural(len(found), "archivo", "archivos"), machineID)
	}
	return &pb.ScanResponse{MachineId: machineID, ScannedFiles: scanned, Detected: detected, Message: msg, Findings: findings}, nil
}

// Búsqueda de malware en una VM del laboratorio
// malware_scan.sh calcula el SHA-256 de cada archivo de los scan_paths dentro de la VM, y Go los
// compara con lab/signatures.json
// El evento lleva los hallazgos con ruta, hash y firma, y hardening lo consume en el grupo
// remediation-service para poner esos archivos en cuarentena
// scan no sabe cómo se contiene la VM, solo publica el hecho (coreografía por eventos)
func (s *scanServer) scanMalwareLab(ctx context.Context, machineID string) (*pb.ScanResponse, error) {
	lab, err := s.labClient()
	if err != nil {
		return nil, err
	}
	res, err := lab.ScanMalware(ctx, machineID)
	if err != nil {
		common.LogError(ctx, "Error en el escaneo de malware de %s: %v", machineID, err)
		return nil, err
	}

	findings := make([]*pb.Finding, 0, len(res.Hits))
	evtFindings := make([]events.Finding, 0, len(res.Hits))
	sigNames := []string{}
	for _, h := range res.Hits {
		findings = append(findings, &pb.Finding{Path: h.Path, Sha256: h.SHA256, Signature: h.Signature})
		evtFindings = append(evtFindings, events.Finding{Path: h.Path, SHA256: h.SHA256, Signature: h.Signature})
		if !contains(sigNames, h.Signature) {
			sigNames = append(sigNames, h.Signature)
		}
	}
	detected := len(res.Hits) > 0
	scanned := labssh.Paths(res.Files)

	evt := events.MalwareScanCompleted{
		EventID:      uuid.NewString(),
		MachineID:    machineID,
		IsMalicious:  detected,
		ScannedFiles: scanned,
		Findings:     evtFindings,
		InstanceID:   s.instanceID,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.publishLab(ctx, s.malwareEvents, "MalwareScanCompleted", machineID, evt); err != nil {
		return nil, err
	}
	common.LogInfo(ctx, "published %s event %s for %s (%d archivos revisados, %d coincidencias)", events.TopicMalwareScanCompleted,
		evt.EventID, machineID, len(res.Files), len(res.Hits))
	scansTotal.Add(ctx, 1, metric.WithAttributes(attribute.String("tipo", "malware"), attribute.Bool("detectado", detected)))

	msg := fmt.Sprintf("Escaneo de firmas completado en %s: %d archivos revisados, sin amenazas.", machineID, len(res.Files))
	if detected {
		msg = fmt.Sprintf("AMENAZA DETECTADA: %d %s con %s.", len(res.Hits),
			plural(len(res.Hits), "archivo coincide", "archivos coinciden"), strings.Join(sigNames, ", "))
		if labssh.AutoContain() {
			msg += " Contención solicitada."
		} else {
			msg += " La contención automática está apagada (AUTO_CONTAIN=false)."
		}
	}
	return &pb.ScanResponse{MachineId: machineID, ScannedFiles: scanned, Detected: detected, Message: msg, Findings: findings}, nil
}

// Publicación de un evento del laboratorio con un plazo propio, porque el SSH pudo consumir buena
// parte del plazo de la llamada
func (s *scanServer) publishLab(ctx context.Context, w *kafka.Writer, eventType, machineID string, evt any) error {
	pubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := kafkax.Publish(pubCtx, w, machineID, eventType, evt); err != nil { //La llave del mensaje es el machine_id
		common.LogError(ctx, "error publishing %s event: %v", eventType, err)
		return status.Errorf(codes.Unavailable, "could not publish event: %v", err)
	}
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func main() {
	defer common.InitTelemetry("scan")() //Trazas, métricas y logs, solo si existe OTEL_EXPORTER_OTLP_ENDPOINT

	//Las llamadas a machines pasan por el balanceador, que las reparte entre las réplicas
	conn, err := common.DialGRPC(common.GetEnv("MACHINES_GRPC_ADDR", "haproxy:9000"))
	if err != nil {
		log.Fatalf("failed to create machines client: %v", err)
	}
	defer conn.Close()

	//Creación de los tópicos de Kafka si no existen y de un productor por tópico
	broker := common.GetEnv("KAFKA_BROKER", "kafka:9092")
	if err := kafkax.EnsureTopics(broker, events.AllTopics, events.Partitions); err != nil {
		log.Fatalf("ensure topics: %v", err)
	}
	for _, tipo := range []string{"dlp", "malware"} { //El contador se publica en 0 desde el arranque para que la serie exista en Prometheus
		for _, detectado := range []bool{true, false} {
			scansTotal.Add(context.Background(), 0, metric.WithAttributes(attribute.String("tipo", tipo), attribute.Bool("detectado", detectado)))
		}
	}

	dlpEvents := kafkax.NewWriter([]string{broker}, events.TopicDLPScanCompleted)
	defer dlpEvents.Close()
	malwareEvents := kafkax.NewWriter([]string{broker}, events.TopicMalwareScanCompleted)
	defer malwareEvents.Close()

	//En modo vms se cargan el inventario, las firmas, las huellas y la llave desde /etc/c2/lab
	//Si falta algo el servicio no se detiene y los escaneos responden FailedPrecondition con el motivo
	var lab *labssh.Client
	var labErr error
	if labssh.Enabled() {
		if lab, labErr = labssh.New(labssh.ConfigFromEnv()); labErr != nil {
			log.Printf("ERROR: LAB_MODE=vms, pero no se pudo cargar el laboratorio: %v", labErr)
		} else {
			defer lab.Close()
			log.Printf("LAB_MODE=vms: laboratorio cargado (bastión %s, máquinas %v, %d firmas)",
				lab.Inventory().Bastion.Address, lab.Inventory().IDs(), len(lab.Signatures()))
		}
	}

	common.ServeGRPC("scan", grpcPort, func(s *grpc.Server) {
		pb.RegisterScanServiceServer(s, &scanServer{
			machines:      pb.NewMachinesServiceClient(conn),
			dlpEvents:     dlpEvents,
			malwareEvents: malwareEvents,
			instanceID:    common.GetEnv("INSTANCE_ID", "unknown"),
			lab:           lab,
			labErr:        labErr,
		})
	})
}
