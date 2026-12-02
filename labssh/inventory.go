package labssh

import (
	"bufio"         //Lectura de hostkeys.txt línea por línea
	"bytes"         //Lectura desde []byte
	"encoding/json" //Lectura de inventory.json y signatures.json
	"fmt"           //Errores
	"net"           //Validación de IPs y de host con puerto
	"os"            //Lectura de los archivos
	"regexp"        //Validación de IDs y hashes
	"strings"       //Separación de campos
)

// Escenarios que entiende controls.sh reset
const (
	ScenarioDLPMalware = "dlp-malware" //groso1 con datos de tarjetas de prueba y una muestra de malware
	ScenarioClean      = "clean"       //groso2 sin archivos de la demo
)

var (
	idRe     = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// VM por la que entra la plataforma (GrosoGW)
// Address es la dirección como la ve un Pod, host.minikube.internal en el puerto 2222, que es el
// reenvío NAT de VirtualBox hacia el puerto 22 de GrosoGW
type Bastion struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	User    string `json:"user"`
}

// VM administrada (Groso1 o Groso2)
type Machine struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	User     string `json:"user"`
	Scenario string `json:"scenario"`  //Escenario dlp-malware o clean
	VBoxName string `json:"vbox_name"` //Nombre en VirtualBox, usado para los snapshots
}

// Contenido de lab/inventory.json, que llega por el ConfigMap lab-inventory montado en /etc/c2/lab
type Inventory struct {
	Bastion      Bastion   `json:"bastion"`
	ManagementIP string    `json:"management_ip"` //IP del bastión en la red interna, la única que puede entrar por SSH
	ScanPaths    []string  `json:"scan_paths"`    //Carpetas que revisan DLP y malware
	Machines     []Machine `json:"machines"`
}

func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !strings.Contains(s, ":")
}

// Lectura y validación de inventory.json
func LoadInventory(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("inventario: %w", err)
	}
	return ParseInventory(data)
}

// Validación de todo lo que después termina en un comando remoto, así un inventario mal escrito
// falla al arrancar el servicio y no a mitad de la demo
func ParseInventory(data []byte) (*Inventory, error) {
	var inv Inventory
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("inventario: JSON inválido: %w", err)
	}
	if !idRe.MatchString(inv.Bastion.ID) {
		return nil, fmt.Errorf("inventario: bastion.id inválido: %q", inv.Bastion.ID)
	}
	if _, _, err := net.SplitHostPort(inv.Bastion.Address); err != nil {
		return nil, fmt.Errorf("inventario: bastion.address debe ser host:puerto: %w", err)
	}
	if inv.Bastion.User == "" {
		inv.Bastion.User = "root"
	}
	if !isIPv4(inv.ManagementIP) {
		return nil, fmt.Errorf("inventario: management_ip inválida: %q", inv.ManagementIP)
	}
	for _, p := range inv.ScanPaths {
		if !strings.HasPrefix(p, "/") || !argRe.MatchString(p) {
			return nil, fmt.Errorf("inventario: scan_path inválida: %q", p)
		}
	}
	if len(inv.Machines) == 0 {
		return nil, fmt.Errorf("inventario: no hay máquinas")
	}
	seen := map[string]bool{inv.Bastion.ID: true}
	for i := range inv.Machines {
		m := &inv.Machines[i]
		if !idRe.MatchString(m.ID) {
			return nil, fmt.Errorf("inventario: id de máquina inválido: %q", m.ID)
		}
		if seen[m.ID] {
			return nil, fmt.Errorf("inventario: id repetido: %q", m.ID)
		}
		seen[m.ID] = true
		if !isIPv4(m.IP) {
			return nil, fmt.Errorf("inventario: ip inválida para %s: %q", m.ID, m.IP)
		}
		if m.User == "" {
			m.User = "root"
		}
		if m.Scenario != ScenarioDLPMalware && m.Scenario != ScenarioClean {
			return nil, fmt.Errorf("inventario: escenario inválido para %s: %q", m.ID, m.Scenario)
		}
	}
	return &inv, nil
}

// Búsqueda de una máquina por ID, y la IP siempre sale de aquí, nunca de la petición
func (inv *Inventory) Lookup(id string) (Machine, bool) {
	for _, m := range inv.Machines {
		if m.ID == id {
			return m, true
		}
	}
	return Machine{}, false
}

// IDs de las máquinas administradas, en el orden del inventario
func (inv *Inventory) IDs() []string {
	ids := make([]string, 0, len(inv.Machines))
	for _, m := range inv.Machines {
		ids = append(ids, m.ID)
	}
	return ids
}

// Relación entre cada sha256 y el nombre de su firma, tomada de lab/signatures.json
type Signatures map[string]string

// Lectura de signatures.json, una lista de objetos con sha256 y name
func LoadSignatures(path string) (Signatures, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("firmas: %w", err)
	}
	return ParseSignatures(data)
}

// Validación de que cada hash tenga 64 caracteres hexadecimales en minúsculas
func ParseSignatures(data []byte) (Signatures, error) {
	var list []struct {
		SHA256 string `json:"sha256"`
		Name   string `json:"name"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("firmas: JSON inválido: %w", err)
	}
	sigs := Signatures{}
	for _, s := range list {
		h := strings.ToLower(strings.TrimSpace(s.SHA256))
		if !sha256Re.MatchString(h) {
			return nil, fmt.Errorf("firmas: sha256 inválido: %q", s.SHA256)
		}
		name := s.Name
		if name == "" {
			name = "firma-" + h[:12]
		}
		sigs[h] = name
	}
	return sigs, nil
}

// Relación entre el id de cada VM y la huella SHA256 de su llave de host ed25519, tomada de hostkeys.txt
type HostKeys map[string]string

// Lectura de hostkeys.txt, con el formato de lab/hostkeys.example.txt
func LoadHostKeys(path string) (HostKeys, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("huellas de host: %w", err)
	}
	return ParseHostKeys(data)
}

// Cada línea lleva el id seguido de la huella, o el id seguido de la salida completa de ssh-keygen -lf
// Se toma el primer campo que empieza con SHA256, y se ignoran las líneas vacías y las que empiezan con #
func ParseHostKeys(data []byte) (HostKeys, error) {
	hk := HostKeys{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		fp := ""
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "SHA256:") {
				fp = f
				break
			}
		}
		if fp == "" || fp == "SHA256:REEMPLAZAR" {
			return nil, fmt.Errorf("huellas de host: línea %d sin huella SHA256 válida", n)
		}
		hk[fields[0]] = fp
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("huellas de host: %w", err)
	}
	return hk, nil
}
