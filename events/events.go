// Contratos de los eventos que viajan por Kafka
package events

import "time" //Fecha de creación de cada evento

const (
	//Tópicos, uno por tipo de evento, donde cada servicio publica los hechos que produce
	TopicDLPScanCompleted     = "scan.dlp.completed"     //Lo publica scan al terminar un escaneo DLP
	TopicMalwareScanCompleted = "scan.malware.completed" //Lo publica scan al terminar un escaneo de malware
	TopicHardeningApplied     = "hardening.applied"      //Lo publica hardening al aplicar la política

	//Las acciones de respuesta del laboratorio van en un solo tópico porque Kafka solo garantiza el
	//orden dentro de una partición, y con el machine_id como llave la secuencia contenida, liberada y
	//reiniciada de una misma máquina nunca llega en desorden
	//El tipo de cada mensaje va en la cabecera event-type, que agrega kafkax.Publish
	TopicResponseActions = "response.actions"

	//Valores de la cabecera event-type en response.actions
	EventIncidentContained = "IncidentContained" //hardening aisló la VM y puso archivos en cuarentena
	EventMachineReleased   = "MachineReleased"   //hardening quitó el aislamiento
	EventLabReset          = "LabReset"          //hardening dejó la VM en el escenario inicial

	//Los consumer groups funcionan como suscripciones, y cada grupo recibe su propia copia de todos
	//los eventos (fan-out), mientras que dentro de un grupo cada evento lo procesa una sola réplica
	GroupMachines    = "machines-service"    //Réplicas de machines que actualizan PostgreSQL
	GroupAudit       = "audit-service"       //Registro de auditoría en el log
	GroupRemediation = "remediation-service" //Réplicas de hardening que contienen la VM al recibir un malware detectado

	//Con 3 particiones hasta 3 réplicas del mismo grupo trabajan en paralelo
	Partitions = 3
)

// Tópicos que todos los servicios crean al arrancar, sin error si ya existen
// audit consume todos, así que también registra response.actions sin cambiar su código
var AllTopics = []string{TopicDLPScanCompleted, TopicMalwareScanCompleted, TopicHardeningApplied, TopicResponseActions}

// Hallazgo de un escaneo, con el mismo significado que el mensaje Finding de c2.proto
// En DLP, Detail lleva los números ya enmascarados y los completos nunca viajan por Kafka
type Finding struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256,omitempty"`
	Signature string `json:"signature,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Hecho inmutable de que se escaneó una máquina buscando datos confidenciales
type DLPScanCompleted struct {
	EventID             string    `json:"event_id"` //Identificador del evento, visible en los logs y en audit
	MachineID           string    `json:"machine_id"`
	HasConfidentialData bool      `json:"has_confidential_data"`
	ScannedFiles        []string  `json:"scanned_files"`
	Findings            []Finding `json:"findings,omitempty"` //Archivos con tarjetas enmascaradas en modo vms
	InstanceID          string    `json:"instance_id"`        //Réplica de scan que publicó el evento
	CreatedAt           time.Time `json:"created_at"`
}

// Hecho de que se escaneó una máquina buscando malware
type MalwareScanCompleted struct {
	EventID      string    `json:"event_id"`
	MachineID    string    `json:"machine_id"`
	IsMalicious  bool      `json:"is_malicious"`
	ScannedFiles []string  `json:"scanned_files"`
	Findings     []Finding `json:"findings,omitempty"` //Ruta, sha256 y firma en modo vms, que hardening pone en cuarentena
	InstanceID   string    `json:"instance_id"`
	CreatedAt    time.Time `json:"created_at"`
}

// Hecho de que se aplicó la política de hardening en una máquina
type HardeningApplied struct {
	EventID         string    `json:"event_id"`
	MachineID       string    `json:"machine_id"`
	HardeningStatus string    `json:"hardening_status"` //En modo vms es OK solo si pasan todos los controles
	Modified        bool      `json:"modified"`         //Indica si se corrigió algo o si ya cumplía
	Score           int       `json:"score,omitempty"`  //Controles que pasan al final en modo vms
	Total           int       `json:"total,omitempty"`  //Controles evaluados en modo vms (9)
	InstanceID      string    `json:"instance_id"`
	CreatedAt       time.Time `json:"created_at"`
}

// Evento de response.actions con el que hardening informa que contuvo una máquina
// machines lo consume y marca la máquina como bloqueada
type IncidentContained struct {
	EventID       string    `json:"event_id"`
	MachineID     string    `json:"machine_id"`
	SourceEventID string    `json:"source_event_id"` //MalwareScanCompleted que lo disparó
	Quarantined   []string  `json:"quarantined"`     //Rutas originales de los archivos movidos a cuarentena
	Isolated      bool      `json:"isolated"`
	InstanceID    string    `json:"instance_id"` //Réplica de hardening que contuvo la máquina
	CreatedAt     time.Time `json:"created_at"`
}

// Evento de response.actions que indica que se quitó el aislamiento de una máquina
// machines lo consume y marca la máquina como no bloqueada
type MachineReleased struct {
	EventID    string    `json:"event_id"`
	MachineID  string    `json:"machine_id"`
	InstanceID string    `json:"instance_id"`
	CreatedAt  time.Time `json:"created_at"`
}

// Evento de response.actions que indica que una máquina volvió al escenario inicial
// machines deja su fila con hardening en FAIL, puntaje 0, sin datos confidenciales y sin aislar
type LabReset struct {
	EventID    string    `json:"event_id"`
	MachineID  string    `json:"machine_id"`
	Scenario   string    `json:"scenario"`        //Escenario dlp-malware o clean
	Total      int       `json:"total,omitempty"` //Controles que se evalúan (9), así la fila queda en 0/9
	InstanceID string    `json:"instance_id"`
	CreatedAt  time.Time `json:"created_at"`
}
