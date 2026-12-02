package labssh

import (
	"bytes"         //Buffers de stdout y stderr
	"context"       //Cancelación y trazas
	"errors"        //errors.As para los errores de SSH
	"fmt"           //Errores
	"net"           //Direcciones y conexiones
	"os"            //Lectura de la llave privada
	"path/filepath" //Rutas dentro de LAB_DIR
	"strings"       //Nombres de spans
	"sync"          //Conexión al bastión compartida entre goroutines
	"time"          //Plazos y duración

	"go.opentelemetry.io/otel"           //Trazas y métricas
	"go.opentelemetry.io/otel/attribute" //Atributos de spans y métricas
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/crypto/ssh"       //Cliente SSH
	"google.golang.org/grpc/codes"  //Códigos de error de gRPC
	"google.golang.org/grpc/status" //Errores gRPC con código y mensaje

	"c2/common" //GetEnv, LogError y EndSpan
)

// Carpeta donde k8s/scan.yaml y k8s/hardening.yaml montan los archivos del laboratorio
const DefaultDir = "/etc/c2/lab"

const (
	maxStdout = 8 << 20  //Límite de 8 MiB porque la salida de malware_scan.sh crece con el número de archivos
	maxStderr = 64 << 10 //Límite de 64 KiB
)

// Cada comando remoto es un span ssh con la máquina y el script en Jaeger, y cuenta en
// c2_ssh_commands_total y c2_ssh_duration_seconds en Prometheus
var (
	tracer         = otel.Tracer("c2/labssh")
	sshCommands, _ = otel.Meter("c2/labssh").Int64Counter("c2.ssh.commands",
		metric.WithDescription("Comandos SSH ejecutados en las VMs del laboratorio"))
	sshDuration, _ = otel.Meter("c2/labssh").Float64Histogram("c2.ssh.duration",
		metric.WithDescription("Duración de los comandos SSH en las VMs del laboratorio"), metric.WithUnit("s"))
)

// Modo del laboratorio, vms o folders según LAB_MODE del ConfigMap lab-config
// Sin la variable, como en docker-compose, el modo es folders
func Mode() string {
	if strings.EqualFold(common.GetEnv("LAB_MODE", "folders"), "vms") {
		return "vms"
	}
	return "folders"
}

// Indica si el laboratorio está en modo vms
func Enabled() bool { return Mode() == "vms" }

// Indica si hardening debe contener la VM por sí solo al recibir un malware detectado
func AutoContain() bool { return strings.EqualFold(common.GetEnv("AUTO_CONTAIN", "false"), "true") }

// Origen de los archivos del laboratorio y plazo de conexión
type Config struct {
	Dir            string        //Carpeta con inventory.json, signatures.json, id_ed25519 y hostkeys.txt
	ConnectTimeout time.Duration //Plazo para el bastión, el salto y el handshake con cada VM
	InstanceID     string        //Réplica que va en los eventos que publican Contain, Release y ResetAll
}

// Configuración a partir de LAB_DIR e INSTANCE_ID
func ConfigFromEnv() Config {
	return Config{
		Dir:            common.GetEnv("LAB_DIR", DefaultDir),
		ConnectTimeout: 5 * time.Second,
		InstanceID:     common.GetEnv("INSTANCE_ID", "unknown"),
	}
}

// Cliente que ejecuta los scripts en las VMs, seguro para usarse desde varias goroutines
type Client struct {
	inv      *Inventory
	sigs     Signatures
	hostKeys HostKeys
	signer   ssh.Signer
	timeout  time.Duration
	instance string

	mu      sync.Mutex
	bastion *ssh.Client //Conexión al bastión, compartida y reutilizada
}

// Carga del inventario, las firmas, las huellas y la llave
// Falla al arrancar si falta algo, lo que evita fallar a mitad de la demo
func New(cfg Config) (*Client, error) {
	if cfg.Dir == "" {
		cfg.Dir = DefaultDir
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	inv, err := LoadInventory(filepath.Join(cfg.Dir, "inventory.json"))
	if err != nil {
		return nil, err
	}
	sigs, err := LoadSignatures(filepath.Join(cfg.Dir, "signatures.json"))
	if err != nil {
		return nil, err
	}
	hk, err := LoadHostKeys(filepath.Join(cfg.Dir, "hostkeys.txt"))
	if err != nil {
		return nil, err
	}
	for _, id := range append([]string{inv.Bastion.ID}, inv.IDs()...) {
		if _, ok := hk[id]; !ok {
			return nil, fmt.Errorf("hostkeys.txt no tiene la huella de %s", id)
		}
	}
	key, err := os.ReadFile(filepath.Join(cfg.Dir, "id_ed25519"))
	if err != nil {
		return nil, fmt.Errorf("llave SSH de la plataforma: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("llave SSH de la plataforma: %w", err)
	}
	return &Client{inv: inv, sigs: sigs, hostKeys: hk, signer: signer, timeout: cfg.ConnectTimeout, instance: cfg.InstanceID}, nil
}

// Inventario cargado
func (c *Client) Inventory() *Inventory { return c.inv }

// Firmas de malware cargadas
func (c *Client) Signatures() Signatures { return c.sigs }

// Cierre de la conexión al bastión
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bastion == nil {
		return nil
	}
	err := c.bastion.Close()
	c.bastion = nil
	return err
}

// Configuración SSH con la llave de la plataforma y la huella fijada por ID
// Solo se acepta ed25519 como algoritmo de llave de host, porque la huella guardada es la de
// ssh_host_ed25519_key
func (c *Client) clientConfig(id, user string) *ssh.ClientConfig {
	want := c.hostKeys[id]
	return &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(c.signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if got := ssh.FingerprintSHA256(key); got != want {
				return fmt.Errorf("la huella de %s no coincide (esperada %s, recibida %s)", id, want, got)
			}
			return nil
		},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           c.timeout,
	}
}

// Conexión al bastión, que se abre si no existe
// Si la conexión muere, por ejemplo al reiniciar el bastión, la goroutine de Wait la descarta y
// la siguiente llamada abre otra
func (c *Client) getBastion(ctx context.Context) (*ssh.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bastion != nil {
		return c.bastion, nil
	}
	if err := ctx.Err(); err != nil { //Se agotó el tiempo mientras otra goroutine intentaba conectar
		return nil, err
	}
	b, err := c.dialBastion(ctx)
	if err != nil {
		return nil, err
	}
	c.bastion = b
	go func() {
		_ = b.Wait()
		c.mu.Lock()
		if c.bastion == b {
			c.bastion = nil
		}
		c.mu.Unlock()
	}()
	return b, nil
}

// ssh.Dial con un límite de tiempo que cubre también el handshake SSH
// ssh.Dial solo limita la conexión TCP, y si el bastión la acepta pero el handshake no avanza se
// queda esperando sin límite con c.mu tomado, mientras las demás llamadas esperan detrás
// El plazo es c.timeout (5 s) o el del ctx, el que llegue primero, y después se quita porque la
// conexión se reutiliza
func (c *Client) dialBastion(ctx context.Context) (*ssh.Client, error) {
	addr := c.inv.Bastion.Address
	d := net.Dialer{Timeout: c.timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, c.clientConfig(c.inv.Bastion.ID, c.inv.Bastion.User))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{}) //Sin plazo, la conexión queda abierta para las siguientes llamadas
	return ssh.NewClient(cc, chans, reqs), nil
}

func (c *Client) dropBastion(b *ssh.Client) {
	c.mu.Lock()
	if c.bastion == b {
		c.bastion = nil
	}
	c.mu.Unlock()
	_ = b.Close()
}

// Conexión SSH a la VM a través del bastión, el equivalente en Go de ssh -J
func (c *Client) dial(ctx context.Context, m Machine) (*ssh.Client, error) {
	addr := net.JoinHostPort(m.IP, "22")
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		b, err := c.getBastion(ctx)
		if err != nil {
			return nil, fmt.Errorf("bastión %s (%s): %w", c.inv.Bastion.ID, c.inv.Bastion.Address, err)
		}
		dctx, cancel := context.WithTimeout(ctx, c.timeout)
		conn, err := b.DialContext(dctx, "tcp", addr)
		cancel()
		if err != nil {
			var openErr *ssh.OpenChannelError
			switch {
			case errors.As(err, &openErr) || ctx.Err() != nil:
				return nil, err //El bastión respondió pero la VM no (apagada o con IP incorrecta), y reintentar no ayuda
			case errors.Is(err, context.DeadlineExceeded) && c.bastionAlive(b):
				//Pasaron 5 s sin respuesta pero el bastión sigue vivo, así que la que no contesta es la VM,
				//por ejemplo recién apagada mientras el bastión la tiene en su caché ARP
				//La conexión al bastión no se descarta porque es compartida y cerrarla cortaría las
				//sesiones con las demás VMs
				return nil, fmt.Errorf("la VM no contestó en %v (el bastión sí responde)", c.timeout)
			}
			lastErr = err //La conexión al bastión está muerta, así que se descarta y se reabre una vez
			c.dropBastion(b)
			continue
		}
		return c.handshake(ctx, conn, addr, m)
	}
	return nil, lastErr
}

// Revisión de que la conexión al bastión siga viva, como ServerAliveInterval de OpenSSH
// Se envía una petición keepalive@openssh.com y se espera la respuesta hasta 2 s
// sshd contesta que no la conoce (REQUEST_FAILURE), y eso basta porque lo que importa es que contestó
func (c *Client) bastionAlive(b *ssh.Client) bool {
	done := make(chan error, 1)
	go func() {
		_, _, err := b.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(2 * time.Second):
		return false
	}
}

// La VM aceptó la conexión pero el handshake SSH no terminó a tiempo
var errHandshakeTimeout = errors.New("tiempo agotado en el handshake SSH")

// Indica si la conexión se quedó sin respuesta, con el bastión o en el handshake con la VM
// Pasa cuando la red de VirtualBox pierde un paquete al abrir la conexión, y un reintento es
// seguro porque todavía no se ejecutó nada en la VM
// No incluye una VM que no contestó (apagada) ni los errores de huella
func isStall(err error) bool {
	var ne net.Error
	return errors.Is(err, errHandshakeTimeout) || (errors.As(err, &ne) && ne.Timeout())
}

// dial con un reintento si el primer intento se quedó sin respuesta y aún queda tiempo
func (c *Client) connect(ctx context.Context, m Machine) (*ssh.Client, error) {
	client, err := c.dial(ctx, m)
	if err == nil || !isStall(err) || ctx.Err() != nil {
		return client, err
	}
	trace.SpanFromContext(ctx).AddEvent("reintento: la conexión SSH no respondió", trace.WithAttributes(attribute.String("error", err.Error())))
	common.LogInfo(ctx, "[labssh] %s: la conexión SSH no respondió (%v); se reintenta una vez", m.ID, err)
	return c.dial(ctx, m)
}

// Handshake SSH con la VM sobre el canal del bastión, con plazo propio, porque
// ClientConfig.Timeout solo aplica a ssh.Dial y el canal del bastión no acepta deadlines
func (c *Client) handshake(ctx context.Context, conn net.Conn, addr string, m Machine) (*ssh.Client, error) {
	type result struct {
		client *ssh.Client
		err    error
	}
	done := make(chan result, 1)
	go func() {
		cc, chans, reqs, err := ssh.NewClientConn(conn, addr, c.clientConfig(m.ID, m.User))
		if err != nil {
			done <- result{err: err}
			return
		}
		done <- result{client: ssh.NewClient(cc, chans, reqs)}
	}()
	timer := time.NewTimer(c.timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			_ = conn.Close()
		}
		return r.client, r.err
	case <-timer.C:
		_ = conn.Close()
		return nil, fmt.Errorf("handshake SSH con %s: %w", m.ID, errHandshakeTimeout)
	case <-ctx.Done():
		_ = conn.Close()
		return nil, ctx.Err()
	}
}

// Salida de un script
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}

// Conversión de un código de salida distinto de 0 en codes.Internal
// El stderr va al log con la traza, no a la respuesta
func (r *Result) Check(ctx context.Context, machineID, scriptName string) error {
	if r.ExitCode == 0 {
		return nil
	}
	common.LogError(ctx, "[labssh] %s %s salió con código %d: %s", machineID, scriptName, r.ExitCode, tail(r.Stderr, 800))
	return status.Errorf(codes.Internal, "%s: %s falló (código %d)", machineID, scriptName, r.ExitCode)
}

func tail(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > n {
		s = "…" + s[len(s)-n:]
	}
	return strings.ReplaceAll(s, "\n", " | ")
}

// Ejecución de un script embebido en una VM del inventario
// args son tokens fijos que se validan con argRe, y los datos variables van en stdin
// Los errores ya son errores gRPC, NotFound si la máquina no está en el inventario,
// InvalidArgument si un argumento no es válido, Unavailable si no se pudo conectar o se
// cortó la sesión, y el error del contexto si se canceló
// Un código de salida distinto de 0 no es error aquí, viene en Result.ExitCode y se revisa
// con Result.Check
func (c *Client) Run(ctx context.Context, machineID, scriptName string, args []string, stdin []byte) (res *Result, err error) {
	m, ok := c.inv.Lookup(machineID)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "la máquina %s no está en el inventario del laboratorio", machineID)
	}
	script, err := Script(scriptName)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	cmd, err := BuildCommand(script, args)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	name := strings.TrimSuffix(scriptName, ".sh")
	ctx, span := tracer.Start(ctx, "ssh "+machineID+" "+name,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("c2.machine", machineID),
			attribute.String("c2.script", name),
			attribute.String("net.peer.name", m.IP)))
	start := time.Now()
	outcome := "error"
	defer func() {
		attrs := metric.WithAttributes(
			attribute.String("machine", machineID),
			attribute.String("script", name),
			attribute.String("result", outcome))
		sshCommands.Add(ctx, 1, attrs)
		sshDuration.Record(ctx, time.Since(start).Seconds(), attrs)
		if res != nil {
			span.SetAttributes(attribute.Int("exit_code", res.ExitCode))
		}
		common.EndSpan(span, err)
	}()

	client, err := c.connect(ctx, m)
	if err != nil {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		return nil, status.Errorf(codes.Unavailable, "%s no responde por SSH: %v", machineID, err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "%s: no se pudo abrir la sesión SSH: %v", machineID, err)
	}
	defer sess.Close()

	stdout := &limitedBuffer{max: maxStdout}
	stderr := &limitedBuffer{max: maxStderr}
	sess.Stdout = stdout
	sess.Stderr = stderr
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	var runErr error
	select {
	case runErr = <-done:
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = client.Close() //Se desbloquea sess.Run
		<-done
		return nil, status.FromContextError(ctx.Err()).Err()
	}

	res = &Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Duration: time.Since(start)}
	var exitErr *ssh.ExitError
	switch {
	case runErr == nil:
		res.ExitCode = 0
	case errors.As(runErr, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	default:
		res = nil
		return nil, status.Errorf(codes.Unavailable, "%s: la sesión SSH se cortó: %v", machineID, runErr)
	}
	if stdout.truncated {
		common.LogError(ctx, "[labssh] %s %s: la salida pasó de %d bytes y se recortó", machineID, scriptName, maxStdout)
	}
	outcome = "ok"
	if res.ExitCode != 0 {
		outcome = "fail"
	}
	return res, nil
}

// Buffer que guarda hasta max bytes y descarta el resto sin bloquear al script remoto
type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
			l.truncated = true
		} else {
			l.buf.Write(p)
		}
	} else if len(p) > 0 {
		l.truncated = true
	}
	return len(p), nil
}

func (l *limitedBuffer) Bytes() []byte { return l.buf.Bytes() }
