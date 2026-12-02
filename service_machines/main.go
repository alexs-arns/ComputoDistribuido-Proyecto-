package main

import (
	"context"       //Contexto de cada llamada gRPC y del consumidor de Kafka
	"database/sql"  //Acceso a bases de datos SQL
	"encoding/json" //Decodificación de los eventos de Kafka
	"fmt"           //Formato de cadenas y errores
	"log"           //Mensajes en el log
	"os/signal"     //Apagado ordenado del consumidor
	"path/filepath" //Ruta del inventario del laboratorio
	"strings"       //Armado del UPDATE de varias columnas
	"syscall"       //Señales SIGINT y SIGTERM

	"github.com/segmentio/kafka-go"      //Mensajes de Kafka
	"go.opentelemetry.io/otel"           //Spans de las consultas a PostgreSQL
	"go.opentelemetry.io/otel/attribute" //Atributos de los spans
	"go.opentelemetry.io/otel/trace"     //Tipo Span de OpenTelemetry
	"google.golang.org/grpc"             //Servidor gRPC
	"google.golang.org/grpc/codes"       //Códigos de error de gRPC (NotFound, Internal y otros)
	"google.golang.org/grpc/status"      //Errores gRPC con código y mensaje

	"c2/common"         //Código compartido entre servicios
	"c2/events"         //Tópicos y eventos de Kafka
	"c2/kafkax"         //Creación de tópicos y consumo en Kafka
	"c2/labssh"         //Modo del laboratorio e inventario de VMs, sin conexión SSH
	pb "c2/proto_gen"   //Código generado desde api/c2.proto
	"github.com/lib/pq" //Driver de PostgreSQL, con pq.Array para la lista de IDs del inventario
)

const grpcPort = 50051

var tracer = otel.Tracer("c2/machines")

// Span de una consulta a PostgreSQL, que en Jaeger aparece como un paso más de la traza
// Por ejemplo, la traza de un escaneo termina con "UPDATE machines" dentro del consumidor de Kafka
func dbSpan(ctx context.Context, operation string) (context.Context, trace.Span) {
	return tracer.Start(ctx, operation+" machines",
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("db.system", "postgresql"), attribute.String("db.operation", operation)))
}

// Cierre del span, donde una fila inexistente no se considera error de la base de datos
func endDBSpan(span trace.Span, err error) {
	if err == sql.ErrNoRows {
		err = nil
	}
	common.EndSpan(span, err)
}

type PostgresStore struct { //Patrón Repository que encapsula el acceso a datos y ofrece una interfaz para la base de datos
	db *sql.DB
}

func NewPostgresStore(connStr string) (*PostgresStore, error) { //Conexión a PostgreSQL con la cadena de conexión recibida
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		return nil, err
	}
	return &PostgresStore{db: db}, nil
}

func (s *PostgresStore) InitSchema() error { //Creación de la tabla machines si no existe y de sus registros iniciales
	query := `
	CREATE TABLE IF NOT EXISTS machines (
		id VARCHAR(50) PRIMARY KEY,
		hardening_status VARCHAR(20) DEFAULT 'FAIL',
		has_confidential_data BOOLEAN DEFAULT false,
		is_blocked BOOLEAN DEFAULT false
	);

	INSERT INTO machines (id, hardening_status) VALUES
		('machine_1', 'FAIL'),
		('machine_2', 'FAIL'),
		('machine_3', 'FAIL')
	ON CONFLICT (id) DO NOTHING;

	--Columnas del puntaje del hardening, por ejemplo 7 de 9
	--Con IF NOT EXISTS se agregan a una tabla existente sin perder los datos
	ALTER TABLE machines ADD COLUMN IF NOT EXISTS hardening_score INTEGER DEFAULT 0;
	ALTER TABLE machines ADD COLUMN IF NOT EXISTS hardening_total INTEGER DEFAULT 0;
	`
	_, err := s.db.Exec(query)
	return err
}

// Alta de las máquinas recibidas que todavía no existen y baja de las filas que no están en la lista
// En modo vms la tabla queda con groso1 y groso2, y en modo folders con machine_1 a machine_3
func (s *PostgresStore) SeedMachines(ids []string) (removed int64, err error) {
	for _, id := range ids {
		if _, err := s.db.Exec("INSERT INTO machines (id, hardening_status) VALUES ($1, 'FAIL') ON CONFLICT (id) DO NOTHING", id); err != nil {
			return 0, err
		}
	}
	res, err := s.db.Exec("DELETE FROM machines WHERE id <> ALL($1)", pq.Array(ids))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Máquinas del modo folders, que corresponden a las carpetas de data_machines/ y al INSERT de InitSchema
// Al arrancar en modo folders la tabla queda solo con ellas
var folderMachines = []string{"machine_1", "machine_2", "machine_3"}

const machineColumns = "id, hardening_status, has_confidential_data, is_blocked, hardening_score, hardening_total"

func scanMachine(row interface{ Scan(...any) error }) (*pb.Machine, error) { //Conversión de una fila de la tabla al mensaje Machine de protobuf
	m := &pb.Machine{}
	err := row.Scan(&m.Id, &m.HardeningStatus, &m.HasConfidentialData, &m.IsBlocked, &m.HardeningScore, &m.HardeningTotal)
	return m, err
}

func (s *PostgresStore) GetAll(ctx context.Context) (_ []*pb.Machine, err error) { //Todas las máquinas de la base de datos ordenadas por ID
	ctx, span := dbSpan(ctx, "SELECT")
	defer func() { endDBSpan(span, err) }()
	rows, err := s.db.QueryContext(ctx, "SELECT "+machineColumns+" FROM machines ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var machines []*pb.Machine
	for rows.Next() { //Recorrido de cada fila del resultado
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		machines = append(machines, m)
	}
	return machines, rows.Err()
}

func (s *PostgresStore) Get(ctx context.Context, id string) (_ *pb.Machine, err error) { //Máquina con el ID indicado, o sql.ErrNoRows si no existe
	ctx, span := dbSpan(ctx, "SELECT")
	defer func() { endDBSpan(span, err) }()
	return scanMachine(s.db.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM machines WHERE id = $1", id))
}

// Actualización de varias columnas en un solo UPDATE, por ejemplo el estado, el puntaje y el total
// del hardening
// Los nombres de columna son constantes del código y nunca vienen del cliente
func (s *PostgresStore) UpdateColumns(ctx context.Context, id string, columns []string, values []any) (_ *pb.Machine, err error) {
	ctx, span := dbSpan(ctx, "UPDATE")
	defer func() { endDBSpan(span, err) }()
	sets := make([]string, len(columns))
	for i, c := range columns {
		sets[i] = fmt.Sprintf("%s = $%d", c, i+1) //Cada columna con su parámetro numerado de la consulta
	}
	args := append(append([]any{}, values...), id) //El id va como último parámetro
	query := fmt.Sprintf("UPDATE machines SET %s WHERE id = $%d RETURNING %s", strings.Join(sets, ", "), len(columns)+1, machineColumns)
	return scanMachine(s.db.QueryRowContext(ctx, query, args...))
}

// Servidor gRPC de MachinesService, definido en api/c2.proto
type machinesServer struct {
	pb.UnimplementedMachinesServiceServer //Respuesta "not implemented" para los RPC sin implementación
	store                                 *PostgresStore
}

func toGRPCError(id string, err error) error { //Conversión de errores de la base de datos a códigos gRPC
	if err == sql.ErrNoRows {
		return status.Errorf(codes.NotFound, "machine %s not found", id)
	}
	log.Printf("DB error for %s: %v", id, err)
	return status.Error(codes.Internal, "database error")
}

func (s *machinesServer) ListMachines(ctx context.Context, req *pb.ListMachinesRequest) (*pb.ListMachinesResponse, error) {
	machines, err := s.store.GetAll(ctx)
	if err != nil {
		return nil, toGRPCError("", err)
	}
	return &pb.ListMachinesResponse{Machines: machines}, nil
}

func (s *machinesServer) GetMachine(ctx context.Context, req *pb.MachineRequest) (*pb.Machine, error) {
	m, err := s.store.Get(ctx, req.GetMachineId())
	if err != nil {
		return nil, toGRPCError(req.GetMachineId(), err)
	}
	return m, nil
}

// Texto del log de una actualización, con la máquina, cada columna y su nuevo valor
func describeUpdate(machineID string, columns []string, values []any) string {
	parts := make([]string, len(columns))
	for i, c := range columns {
		parts[i] = fmt.Sprintf("%s = %v", c, values[i])
	}
	return machineID + "." + strings.Join(parts, ", ")
}

// Handler de los eventos de Kafka del grupo machines-service, que decide qué columnas actualizar
// según el tópico
// Es idempotente, porque marcar una máquina como bloqueada dos veces da el mismo resultado, así
// que no hace falta deduplicar aunque Kafka entregue cada mensaje al menos una vez
func eventHandler(store *PostgresStore, instanceID string) kafkax.Handler {
	return func(ctx context.Context, msg kafka.Message) error { //ctx trae la traza del productor, propagada por kafkax.Consume
		var machineID string
		var columns []string //Columnas que cambia el evento, normalmente una
		var values []any
		var err error

		switch msg.Topic {
		case events.TopicDLPScanCompleted:
			var evt events.DLPScanCompleted
			err = json.Unmarshal(msg.Value, &evt)
			machineID, columns, values = evt.MachineID, []string{"has_confidential_data"}, []any{evt.HasConfidentialData}
		case events.TopicMalwareScanCompleted:
			if labssh.Enabled() { //En modo vms is_blocked significa aislada y solo lo cambian IncidentContained y MachineReleased
				return nil
			}
			var evt events.MalwareScanCompleted
			err = json.Unmarshal(msg.Value, &evt)
			machineID, columns, values = evt.MachineID, []string{"is_blocked"}, []any{evt.IsMalicious}
		case events.TopicHardeningApplied:
			var evt events.HardeningApplied
			err = json.Unmarshal(msg.Value, &evt)
			machineID, columns, values = evt.MachineID, []string{"hardening_status"}, []any{evt.HardeningStatus}
			if evt.Total > 0 { //En modo vms el evento también trae el puntaje, y en modo folders Total vale 0
				columns = append(columns, "hardening_score", "hardening_total")
				values = append(values, evt.Score, evt.Total)
			}
		case events.TopicResponseActions: //Varios tipos de evento en un mismo tópico, identificados por la cabecera event-type
			switch kafkax.EventType(msg) {
			case events.EventLabReset: //La VM volvió al escenario inicial y su fila también
				var evt events.LabReset
				err = json.Unmarshal(msg.Value, &evt)
				machineID = evt.MachineID
				columns = []string{"hardening_status", "hardening_score", "has_confidential_data", "is_blocked"}
				values = []any{"FAIL", 0, false, false}
				if evt.Total > 0 {
					columns = append(columns, "hardening_total")
					values = append(values, evt.Total)
				}
			case events.EventIncidentContained: //hardening aisló la VM
				var evt events.IncidentContained
				err = json.Unmarshal(msg.Value, &evt)
				machineID, columns, values = evt.MachineID, []string{"is_blocked"}, []any{true}
			case events.EventMachineReleased: //hardening quitó el aislamiento de la VM
				var evt events.MachineReleased
				err = json.Unmarshal(msg.Value, &evt)
				machineID, columns, values = evt.MachineID, []string{"is_blocked"}, []any{false}
			default:
				return nil //Se ignora un tipo de evento desconocido
			}
		default:
			return nil //Se ignora un tópico desconocido
		}
		if err != nil {
			common.LogError(ctx, "[%s] invalid event on %s (offset=%d) skipped: %v", instanceID, msg.Topic, msg.Offset, err)
			return nil //Un mensaje mal formado no se corrige con reintentos (en producción iría a un tópico DLQ)
		}

		if _, err := store.UpdateColumns(ctx, machineID, columns, values); err != nil {
			if err == sql.ErrNoRows {
				common.LogInfo(ctx, "[%s] %s: machine %s not found, event skipped", instanceID, msg.Topic, machineID)
				return nil
			}
			return err //Ante un error de la base de datos Consume reintenta hasta 3 veces
		}
		common.LogInfo(ctx, "[%s] %s -> %s (partition=%d offset=%d)",
			instanceID, msg.Topic, describeUpdate(machineID, columns, values), msg.Partition, msg.Offset)
		return nil
	}
}

func main() {
	defer common.InitTelemetry("machines")() //Trazas, métricas y logs, solo si existe OTEL_EXPORTER_OTLP_ENDPOINT

	dbHost := common.GetEnv("DB_HOST", "") //Cadena de conexión a PostgreSQL a partir de variables de entorno
	dbUser := common.GetEnv("DB_USER", "")
	dbPass := common.GetEnv("DB_PASSWORD", "")
	dbName := common.GetEnv("DB_NAME", "")
	connStr := fmt.Sprintf("host=%s user=%s password=%s dbname=%s sslmode=disable", dbHost, dbUser, dbPass, dbName)

	store, err := NewPostgresStore(connStr) //Conexión a PostgreSQL
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer store.db.Close()

	if err := store.InitSchema(); err != nil {
		log.Fatalf("Failed to initialize database schema: %v", err)
	}

	//En modo vms las VMs del inventario también son filas de la tabla, así GetMachine funciona con groso1
	//machines solo lee inventory.json del ConfigMap lab-inventory y no monta la llave SSH, porque nunca
	//entra a las VMs
	if labssh.Enabled() {
		invPath := filepath.Join(common.GetEnv("LAB_DIR", labssh.DefaultDir), "inventory.json")
		if inv, err := labssh.LoadInventory(invPath); err != nil {
			log.Printf("WARNING: LAB_MODE=vms pero no se pudo leer el inventario (%v): las VMs no se agregan a la tabla", err)
		} else if removed, err := store.SeedMachines(inv.IDs()); err != nil {
			log.Fatalf("Failed to add the lab machines: %v", err)
		} else {
			log.Printf("LAB_MODE=vms: máquinas del inventario en la tabla: %v (filas fuera del inventario borradas: %d)", inv.IDs(), removed)
		}
	} else if removed, err := store.SeedMachines(folderMachines); err != nil { //En modo folders la tabla queda solo con machine_1 a machine_3
		log.Fatalf("Failed to keep only the folder machines: %v", err)
	} else if removed > 0 {
		log.Printf("LAB_MODE=folders: se quitaron %d filas del laboratorio de VMs (quedan %v)", removed, folderMachines)
	}

	//machines consume los eventos de scan, hardening y response.actions en el grupo machines-service
	//Las 3 réplicas están en el mismo grupo, así que cada evento lo procesa una sola
	broker := common.GetEnv("KAFKA_BROKER", "kafka:9092")
	instanceID := common.GetEnv("INSTANCE_ID", "unknown")
	if err := kafkax.EnsureTopics(broker, events.AllTopics, events.Partitions); err != nil {
		log.Fatalf("ensure topics: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM) //SIGTERM cancela el contexto, por ejemplo al borrar el Pod
	defer stop()
	consumerDone := make(chan struct{})
	go func() {
		defer close(consumerDone)
		if err := kafkax.Consume(ctx, []string{broker}, events.AllTopics, events.GroupMachines, eventHandler(store, instanceID)); err != nil {
			log.Fatalf("kafka consumer: %v", err)
		}
	}()

	common.ServeGRPC("machines", grpcPort, func(s *grpc.Server) {
		pb.RegisterMachinesServiceServer(s, &machinesServer{store: store})
	})
	<-consumerDone //Se espera a que el consumidor salga del grupo para que Kafka reparta sus particiones de inmediato
}
