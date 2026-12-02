package labssh

import (
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

//Pruebas de las partes que no necesitan una VM, con go test ./labssh

func TestScriptsEmbebidos(t *testing.T) {
	for _, name := range []string{ScriptControls, ScriptContain, ScriptIsolate, ScriptRelease, ScriptDLP, ScriptMalware, ScriptInfo} {
		s, err := Script(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.HasPrefix(s, "#!/usr/bin/env bash") {
			t.Errorf("%s: no empieza con el shebang de bash", name)
		}
		if strings.Contains(s, "\r") {
			t.Errorf("%s: tiene \\r", name)
		}
	}
	if _, err := Script("no-existe.sh"); err == nil {
		t.Error("se esperaba error para un script inexistente")
	}
}

func TestBuildCommandRechazaArgumentos(t *testing.T) {
	for _, bad := range []string{"a b", "$(id)", "x;rm", "`id`", "a'b", ""} {
		if _, err := BuildCommand("echo hola", []string{bad}); err == nil {
			t.Errorf("se esperaba rechazo de %q", bad)
		}
	}
	if _, err := BuildCommand("echo", []string{"reset", "172.23.45.254", "dlp-malware", "/var/tmp"}); err != nil {
		t.Errorf("argumentos válidos rechazados: %v", err)
	}
}

// Ejecución real del comando armado, como lo haría sshd en la VM, con un script que tiene comillas
// simples y lee rutas hostiles por stdin, sin que nada se ejecute fuera de lo esperado
func TestBuildCommandSeEjecutaBien(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("sin bash")
	}
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("sin flock")
	}
	if os.Geteuid() != 0 {
		t.Skip("flock usa /run/c2-lab.lock: requiere root")
	}
	script := "echo \"arg1=$1 arg2=$2\"; echo 'comilla '\"'\"'simple'\"'\"''; while IFS= read -r -d '' f; do printf 'ruta=[%s]\\n' \"$f\"; done"
	cmd, err := BuildCommand(script, []string{"check", "172.23.45.254"})
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command("bash", "-c", cmd)
	c.Stdin = strings.NewReader("/tmp/$(touch /tmp/c2-pwned)\x00/tmp/a b\x00")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := "arg1=check arg2=172.23.45.254\ncomilla 'simple'\nruta=[/tmp/$(touch /tmp/c2-pwned)]\nruta=[/tmp/a b]\n"
	if string(out) != want {
		t.Errorf("salida:\n%q\nesperada:\n%q", out, want)
	}
	if _, err := os.Stat("/tmp/c2-pwned"); err == nil {
		os.Remove("/tmp/c2-pwned")
		t.Error("¡se ejecutó un comando que venía en un nombre de archivo!")
	}
}

func TestInventarioDelRepo(t *testing.T) {
	inv, err := LoadInventory(filepath.Join("..", "lab", "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	if inv.ManagementIP != "172.23.45.254" || len(inv.Machines) != 2 {
		t.Errorf("inventario inesperado: %+v", inv)
	}
	m, ok := inv.Lookup("groso1")
	if !ok || m.IP != "172.23.45.10" || m.Scenario != ScenarioDLPMalware {
		t.Errorf("groso1: %+v", m)
	}
	if _, ok := inv.Lookup("../etc"); ok {
		t.Error("Lookup aceptó un id inventado")
	}
}

func TestInventarioInvalido(t *testing.T) {
	casos := map[string]string{
		"ip mala":         `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"1.2.3.4","scan_paths":["/tmp"],"machines":[{"id":"a","ip":"1.2.3","scenario":"clean"}]}`,
		"escenario":       `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"1.2.3.4","scan_paths":["/tmp"],"machines":[{"id":"a","ip":"1.2.3.5","scenario":"x"}]}`,
		"scan_path":       `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"1.2.3.4","scan_paths":["/tmp; rm"],"machines":[{"id":"a","ip":"1.2.3.5","scenario":"clean"}]}`,
		"id repetido":     `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"1.2.3.4","scan_paths":[],"machines":[{"id":"gw","ip":"1.2.3.5","scenario":"clean"}]}`,
		"sin puerto":      `{"bastion":{"id":"gw","address":"h"},"management_ip":"1.2.3.4","scan_paths":[],"machines":[{"id":"a","ip":"1.2.3.5","scenario":"clean"}]}`,
		"campo de más":    `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"1.2.3.4","scan_paths":[],"machines":[],"extra":1}`,
		"mgmt ipv6":       `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"::1","scan_paths":[],"machines":[{"id":"a","ip":"1.2.3.5","scenario":"clean"}]}`,
		"sin máquinas":    `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"1.2.3.4","scan_paths":[],"machines":[]}`,
		"id con espacios": `{"bastion":{"id":"gw","address":"h:22"},"management_ip":"1.2.3.4","scan_paths":[],"machines":[{"id":"a b","ip":"1.2.3.5","scenario":"clean"}]}`,
	}
	for nombre, js := range casos {
		if _, err := ParseInventory([]byte(js)); err == nil {
			t.Errorf("%s: se esperaba error", nombre)
		}
	}
}

func TestFirmasDelRepo(t *testing.T) {
	sigs, err := LoadSignatures(filepath.Join("..", "lab", "signatures.json"))
	if err != nil {
		t.Fatal(err)
	}
	//Hash de la muestra que escribe controls.sh reset con printf, con los bytes exactos
	if sigs["e42bdff3ca4c132fd034ab59969bf32bcec03cff7d4fd568cae7a44fce55ebe9"] != "C2-Lab.TestSample" {
		t.Errorf("falta la firma de la muestra: %v", sigs)
	}
	if _, err := ParseSignatures([]byte(`[{"sha256":"zz","name":"x"}]`)); err == nil {
		t.Error("se esperaba error con un hash inválido")
	}
}

func TestHostKeys(t *testing.T) {
	hk, err := ParseHostKeys([]byte("# comentario\n\ngrosogw SHA256:abc\ngroso1 256 SHA256:def root@groso1 (ED25519)\n"))
	if err != nil {
		t.Fatal(err)
	}
	if hk["grosogw"] != "SHA256:abc" || hk["groso1"] != "SHA256:def" {
		t.Errorf("huellas: %v", hk)
	}
	if _, err := ParseHostKeys([]byte("groso2 SHA256:REEMPLAZAR\n")); err == nil {
		t.Error("se esperaba error con la plantilla sin llenar")
	}
	//La plantilla del repositorio no debe pasar sin editarla
	if data, err := os.ReadFile(filepath.Join("..", "lab", "hostkeys.example.txt")); err == nil {
		if _, err := ParseHostKeys(data); err == nil {
			t.Error("hostkeys.example.txt pasó la validación sin llenar")
		}
	}
}

func TestParseControls(t *testing.T) {
	var b strings.Builder
	for i, id := range ControlOrder {
		estado := "FAIL"
		if i%2 == 0 {
			estado = "PASS"
		}
		b.WriteString(id + "|" + estado + "|detalle con | barra\n")
	}
	b.WriteString("ruido que no es un control\n")
	lines, err := ParseControls([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	pass, total := Score(lines)
	if pass != 5 || total != 9 || lines[0].Detail != "detalle con | barra" {
		t.Errorf("pass=%d total=%d detalle=%q", pass, total, lines[0].Detail)
	}
	if _, err := ParseControls([]byte("SSH-01|PASS|x\n")); err == nil {
		t.Error("se esperaba error si faltan controles")
	}
	before := make([]ControlLine, len(lines))
	after := make([]ControlLine, len(lines))
	for i, l := range lines {
		before[i] = ControlLine{ID: l.ID, Pass: false}
		after[i] = ControlLine{ID: l.ID, Pass: true, Detail: "ok"}
	}
	rows := CompareControls(before, after)
	if len(rows) != 9 || rows[3].ID != "FW-01" || rows[3].Before || !rows[3].After || rows[3].Title == "" {
		t.Errorf("comparación: %+v", rows[3])
	}
}

func TestLuhnYMascara(t *testing.T) {
	for _, ok := range []string{"4111111111111111", "4012888888881881", "4242424242424242"} {
		if !Luhn(ok) {
			t.Errorf("%s debería pasar Luhn", ok)
		}
	}
	for _, bad := range []string{"4111111111111112", "4028234663852886", "", "4"} {
		if Luhn(bad) {
			t.Errorf("%s no debería pasar Luhn", bad)
		}
	}
	if got := MaskCard("4111111111111111"); got != "4111 •••• •••• 1111" {
		t.Errorf("máscara: %q", got)
	}
}

func TestParseDLP(t *testing.T) {
	out := "/srv/finanzas/clientes.csv\x004111 1111 1111 1111\n" +
		"/srv/finanzas/clientes.csv\x004012-8888-8888-1881\n" +
		"/srv/finanzas/clientes.csv\x004242424242424242\n" +
		"/opt/libreria.js\x004028234663852886\n" + //No pasa Luhn y se descarta
		"linea sin separador\n"
	f := ParseDLP([]byte(out))
	if len(f) != 1 || f[0].Count != 3 || f[0].Path != "/srv/finanzas/clientes.csv" {
		t.Fatalf("hallazgos: %+v", f)
	}
	if strings.Contains(f[0].Detail(), "4111111111111111") || !strings.Contains(f[0].Detail(), "4111 •••• •••• 1111") {
		t.Errorf("el detalle no está enmascarado: %q", f[0].Detail())
	}
}

func TestMalwareYCuarentena(t *testing.T) {
	sample := "e42bdff3ca4c132fd034ab59969bf32bcec03cff7d4fd568cae7a44fce55ebe9"
	other := "34b26d0efe25a413253dd3bbde8bd62edbf45b4b629acfc65d9956651ea2dbc9"
	out := sample + "  /var/tmp/c2-demo/actualizacion.bin\x00" + other + "  /srv/finanzas/clientes.csv\x00" +
		other + "  /tmp/nombre raro/$(id).txt\x00basura\x00"
	files := ParseMalware([]byte(out))
	if len(files) != 3 || files[2].Path != "/tmp/nombre raro/$(id).txt" {
		t.Fatalf("archivos: %+v", files)
	}
	hits := MatchSignatures(files, Signatures{sample: "C2-Lab.TestSample"})
	if len(hits) != 1 || hits[0].Signature != "C2-Lab.TestSample" {
		t.Fatalf("hits: %+v", hits)
	}
	if got := string(EncodeContainInput(hits)); got != sample+" /var/tmp/c2-demo/actualizacion.bin\x00" {
		t.Errorf("stdin de contain.sh: %q", got)
	}
	q, s := ParseContain([]byte("QUARANTINED|/var/tmp/c2-demo/actualizacion.bin\nSKIP|/x|ya no existe\n"))
	if len(q) != 1 || len(s) != 1 || q[0] != "/var/tmp/c2-demo/actualizacion.bin" {
		t.Errorf("cuarentena: %v %v", q, s)
	}
}

func TestParseInfo(t *testing.T) {
	info := ParseInfo([]byte("hostname=groso1\nkernel=6.8.0-49-generic\nuptime=up 2 hours\n"))
	if info["hostname"] != "groso1" || info["uptime"] != "up 2 hours" {
		t.Errorf("info: %v", info)
	}
}

// Bastión que acepta la conexión TCP pero nunca contesta el handshake SSH
// El cliente debe rendirse en su plazo, aquí 300 ms, y dejar libre el mutex
func TestBastionSinRespuestaNoCuelga(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	go func() { //Acepta y no responde nada
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	_, priv, _ := ed25519.GenerateKey(nil)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{
		inv: &Inventory{
			Bastion:  Bastion{ID: "gw", Address: lis.Addr().String(), User: "root"},
			Machines: []Machine{{ID: "vm1", IP: "10.0.0.1", User: "root"}, {ID: "vm2", IP: "10.0.0.2", User: "root"}},
		},
		hostKeys: HostKeys{"gw": "SHA256:x", "vm1": "SHA256:x", "vm2": "SHA256:x"},
		signer:   signer,
		timeout:  300 * time.Millisecond,
	}
	start := time.Now()
	st := c.CheckAll(context.Background(), 5*time.Second) //Dos VMs en paralelo que pasan por el mismo bastión
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("CheckAll tardó %v con un GW que no contesta (debía rendirse en ~300 ms por intento)", d)
	}
	for _, s := range st {
		if s.Reachable || status.Code(s.Err) != codes.Unavailable {
			t.Errorf("%s: se esperaba Unavailable, llegó reachable=%v err=%v", s.MachineID, s.Reachable, s.Err)
		}
	}
}

// Bastión que contesta mientras la VM no, como pasa con una VM recién apagada
// El cliente debe rendirse en su plazo sin cerrar la conexión compartida al bastión, porque
// cerrarla cortaría las sesiones con las demás VMs
func TestVMSinRespuestaNoTiraElBastion(t *testing.T) {
	_, hostPriv, _ := ed25519.GenerateKey(nil)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hostSigner)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	var conexiones atomic.Int32
	go func() { //Bastión falso con SSH real que contesta los keepalive pero nunca abre el canal hacia la VM
		for {
			nc, err := lis.Accept()
			if err != nil {
				return
			}
			conexiones.Add(1)
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs) //Responde que no a keepalive@openssh.com, señal de que el bastión sigue vivo
				for range chans {            //Canal direct-tcpip hacia la VM que nunca contesta
				}
			}()
		}
	}()
	_, priv, _ := ed25519.GenerateKey(nil)
	signer, _ := ssh.NewSignerFromKey(priv)
	c := &Client{
		inv: &Inventory{
			Bastion:  Bastion{ID: "gw", Address: lis.Addr().String(), User: "root"},
			Machines: []Machine{{ID: "vm1", IP: "10.0.0.1", User: "root"}},
		},
		hostKeys: HostKeys{"gw": ssh.FingerprintSHA256(hostSigner.PublicKey()), "vm1": "SHA256:x"},
		signer:   signer,
		timeout:  300 * time.Millisecond,
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err = c.Run(ctx, "vm1", ScriptInfo, nil, nil)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("se esperaba Unavailable, llegó %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("tardó %v (debía rendirse en ~300 ms)", d)
	}
	if n := conexiones.Load(); n != 1 {
		t.Errorf("se abrieron %d conexiones al GW; la primera debía seguir en uso", n)
	}
	if c.bastion == nil {
		t.Error("se descartó la conexión al GW aunque seguía viva")
	}
}

// Si la primera conexión al bastión se queda sin respuesta, como con un paquete perdido en la red
// de VirtualBox, Run reintenta una vez
// Aquí la segunda conexión es un SSH real que rechaza el salto a la VM, así que el error final debe
// ser ese rechazo y no la falta de respuesta del primer intento, con 2 conexiones en total
func TestReintentaSiLaConexionNoResponde(t *testing.T) {
	_, hostPriv, _ := ed25519.GenerateKey(nil)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(hostSigner)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	var conexiones atomic.Int32
	go func() {
		for {
			nc, err := lis.Accept()
			if err != nil {
				return
			}
			if conexiones.Add(1) == 1 {
				defer nc.Close() //Primera conexión, que acepta y no contesta nada
				continue
			}
			go func() { //Segunda conexión, un SSH real que rechaza el canal hacia la VM
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.ConnectionFailed, "No route to host")
				}
			}()
		}
	}()
	_, priv, _ := ed25519.GenerateKey(nil)
	signer, _ := ssh.NewSignerFromKey(priv)
	c := &Client{
		inv: &Inventory{
			Bastion:  Bastion{ID: "gw", Address: lis.Addr().String(), User: "root"},
			Machines: []Machine{{ID: "vm1", IP: "10.0.0.1", User: "root"}},
		},
		hostKeys: HostKeys{"gw": ssh.FingerprintSHA256(hostSigner.PublicKey()), "vm1": "SHA256:x"},
		signer:   signer,
		timeout:  300 * time.Millisecond,
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err = c.Run(ctx, "vm1", ScriptInfo, nil, nil)
	if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "No route to host") {
		t.Fatalf("se esperaba el rechazo del segundo intento, llegó %v", err)
	}
	if n := conexiones.Load(); n != 2 {
		t.Errorf("se abrieron %d conexiones al GW; se esperaban 2 (un reintento)", n)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("tardó %v", d)
	}
}

// CheckBastion con un bastión que acepta la conexión y no responde nada
// Debe rendirse en su plazo sin colgarse e informar la IP de gestión, que es la que muestra el dashboard
func TestCheckBastionSinRespuesta(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()
	go func() { //Acepta y no responde nada
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	_, priv, _ := ed25519.GenerateKey(nil)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{
		inv: &Inventory{
			Bastion:      Bastion{ID: "gw", Address: lis.Addr().String(), User: "root"},
			ManagementIP: "10.0.0.254",
			Machines:     []Machine{{ID: "vm1", IP: "10.0.0.1", User: "root"}},
		},
		hostKeys: HostKeys{"gw": "SHA256:x"},
		signer:   signer,
		timeout:  300 * time.Millisecond,
	}
	start := time.Now()
	st := c.CheckBastion(context.Background(), 5*time.Second)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("CheckBastion tardó %v con un GW que no contesta", d)
	}
	if st.Reachable || st.Err == nil || st.MachineID != "gw" || st.IP != "10.0.0.254" {
		t.Errorf("se esperaba gw 10.0.0.254 sin respuesta, llegó %+v", st)
	}
}
