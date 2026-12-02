// Conexión de los servicios con las VMs del laboratorio
//
// Es agentless, como Ansible, porque no se instala nada en las VMs
// Cada operación abre SSH a través del bastión (GrosoGW) y ejecuta uno de los scripts de
// labssh/scripts/, que viajan embebidos en el binario
//
// Archivos del paquete
// scripts.go con los scripts embebidos y el armado del comando remoto sin inyección de comandos
// inventory.go con el inventario, las firmas de malware y las huellas de host
// parse.go con la lectura de lo que imprimen los scripts (controles, DLP con Luhn, malware y cuarentena)
// client.go con el cliente SSH (bastión y salto, huellas fijadas, trazas y métricas)
// lab.go con las operaciones completas que usan scan y hardening (Harden, ScanMalware, Contain y ResetAll)
package labssh

import (
	"embed"   //Los scripts .sh viajan dentro del binario
	"fmt"     //Errores
	"regexp"  //Validación de los argumentos de los scripts
	"strings" //Armado del comando remoto
)

//go:embed scripts/*.sh
var scriptsFS embed.FS

// Nombres de los scripts embebidos en labssh/scripts/
const (
	ScriptControls = "controls.sh"     //Revisión, corrección y reinicio de los 9 controles y del escenario
	ScriptContain  = "contain.sh"      //Cuarentena de archivos con las rutas por stdin
	ScriptIsolate  = "isolate.sh"      //Aislamiento de red con iptables
	ScriptRelease  = "release.sh"      //Liberación del aislamiento
	ScriptDLP      = "dlp_scan.sh"     //Búsqueda de tarjetas en los archivos
	ScriptMalware  = "malware_scan.sh" //SHA-256 de los archivos
	ScriptInfo     = "info.sh"         //Hostname, kernel y uptime para CheckLab
)

// Patrón de los argumentos de los scripts, que solo pueden ser tokens fijos (IDs, IPs y rutas del
// inventario)
// Los datos variables, como las rutas de archivos encontradas en la VM, viajan por stdin y nunca
// en el comando
var argRe = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)

// Contenido de un script embebido, sin los \r que dejaría una edición en Windows, porque con ellos
// bash fallaría dentro de la VM con el error command not found
func Script(name string) (string, error) {
	b, err := scriptsFS.ReadFile("scripts/" + name)
	if err != nil {
		return "", fmt.Errorf("script %q no existe: %w", name, err)
	}
	return strings.ReplaceAll(string(b), "\r", ""), nil
}

// Se encierra s entre comillas simples para bash, así nada de lo que hay dentro se interpreta
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Armado del comando que se ejecuta en la VM, con la forma
// flock -w 30 /run/c2-lab.lock bash -c '<script>' c2 <args...>
// flock da exclusión mutua por VM, así que si dos réplicas llegan a la vez a la misma máquina una
// espera a la otra hasta 30 s
// Dentro del script $1 y los siguientes son los args, igual que al probarlo a mano con bash -s
func BuildCommand(script string, args []string) (string, error) {
	var b strings.Builder
	b.WriteString("flock -w 30 /run/c2-lab.lock bash -c ")
	b.WriteString(shellQuote(script))
	b.WriteString(" c2")
	for _, a := range args {
		if !argRe.MatchString(a) {
			return "", fmt.Errorf("argumento no permitido para un script remoto: %q", a)
		}
		b.WriteString(" ")
		b.WriteString(shellQuote(a))
	}
	return b.String(), nil
}
