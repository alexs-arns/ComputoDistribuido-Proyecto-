package labssh

import (
	"bytes"   //Separación de la salida de los scripts
	"fmt"     //Textos de detalle
	"strings" //Separación de campos
)

//-------------------- Controles de hardening (controls.sh check) --------------------

// Orden de los 9 controles, el mismo de controls.sh
var ControlOrder = []string{"SSH-01", "SSH-02", "SSH-03", "FW-01", "SVC-01", "KRN-01", "AUTH-01", "UPD-01", "FS-01"}

// Nombres de los controles que muestra el dashboard
var ControlTitles = map[string]string{
	"SSH-01":  "Root solo con llave",
	"SSH-02":  "Sin contraseñas por SSH",
	"SSH-03":  "Sesión SSH acotada",
	"FW-01":   "Firewall con deny por defecto",
	"SVC-01":  "Sin servicios innecesarios",
	"KRN-01":  "Parámetros de red del kernel",
	"AUTH-01": "Caducidad de contraseñas",
	"UPD-01":  "Actualizaciones automáticas",
	"FS-01":   "Permisos de archivos sensibles",
}

// Línea de controls.sh check, con el ID, PASS o FAIL y el detalle separados por barras verticales
type ControlLine struct {
	ID     string
	Pass   bool
	Detail string
}

// Lectura de la salida de controls.sh check, devuelta en el orden de ControlOrder
// Falla si falta alguno de los 9 controles, por ejemplo si el script se cortó a la mitad
func ParseControls(out []byte) ([]ControlLine, error) {
	got := map[string]ControlLine{}
	for _, raw := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(strings.TrimSpace(raw), "|", 3)
		if len(parts) < 2 {
			continue
		}
		if _, known := ControlTitles[parts[0]]; !known || (parts[1] != "PASS" && parts[1] != "FAIL") {
			continue
		}
		cl := ControlLine{ID: parts[0], Pass: parts[1] == "PASS"}
		if len(parts) == 3 {
			cl.Detail = parts[2]
		}
		got[cl.ID] = cl
	}
	lines := make([]ControlLine, 0, len(ControlOrder))
	for _, id := range ControlOrder {
		cl, ok := got[id]
		if !ok {
			return nil, fmt.Errorf("controls.sh check no reportó %s", id)
		}
		lines = append(lines, cl)
	}
	return lines, nil
}

// Cantidad de controles que pasan
func Score(lines []ControlLine) (pass, total int) {
	for _, l := range lines {
		if l.Pass {
			pass++
		}
	}
	return pass, len(lines)
}

// Fila de la tabla antes y después, que se traduce 1 a 1 a pb.ControlResult
type ControlComparison struct {
	ID     string
	Title  string
	Before bool
	After  bool
	Detail string //Detalle de la revisión final
}

// Unión de la revisión de antes y la de después, las dos en el orden de ControlOrder
func CompareControls(before, after []ControlLine) []ControlComparison {
	prev := map[string]bool{}
	for _, l := range before {
		prev[l.ID] = l.Pass
	}
	rows := make([]ControlComparison, 0, len(after))
	for _, l := range after {
		rows = append(rows, ControlComparison{ID: l.ID, Title: ControlTitles[l.ID], Before: prev[l.ID], After: l.Pass, Detail: l.Detail})
	}
	return rows
}

//-------------------- Malware (malware_scan.sh) --------------------

// Archivo de la VM con su SHA-256
type FileHash struct {
	Path   string
	SHA256 string
}

// Lectura de la salida de malware_scan.sh, con registros de hash y ruta separados por NUL
func ParseMalware(out []byte) []FileHash {
	var files []FileHash
	for _, rec := range bytes.Split(out, []byte{0}) {
		s := string(rec)
		hash, path, ok := strings.Cut(s, "  ")
		if !ok || !sha256Re.MatchString(hash) || !strings.HasPrefix(path, "/") {
			continue
		}
		files = append(files, FileHash{Path: path, SHA256: hash})
	}
	return files
}

// Archivo cuyo hash coincide con una firma
type MalwareHit struct {
	Path      string
	SHA256    string
	Signature string
}

// Comparación de los hashes de la VM con lab/signatures.json
func MatchSignatures(files []FileHash, sigs Signatures) []MalwareHit {
	var hits []MalwareHit
	for _, f := range files {
		if name, ok := sigs[f.SHA256]; ok {
			hits = append(hits, MalwareHit{Path: f.Path, SHA256: f.SHA256, Signature: name})
		}
	}
	return hits
}

// Solo las rutas, para ScanResponse.scanned_files
func Paths(files []FileHash) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.Path)
	}
	return out
}

// Armado del stdin de contain.sh, con hash y ruta separados por NUL
// Las rutas viajan como datos, nunca dentro del comando
func EncodeContainInput(hits []MalwareHit) []byte {
	var b bytes.Buffer
	for _, h := range hits {
		b.WriteString(h.SHA256)
		b.WriteByte(' ')
		b.WriteString(h.Path)
		b.WriteByte(0)
	}
	return b.Bytes()
}

// Lectura de la salida de contain.sh, con líneas QUARANTINED y la ruta, o SKIP con la ruta y el motivo
func ParseContain(out []byte) (quarantined, skipped []string) {
	for _, raw := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(raw, "QUARANTINED|"):
			quarantined = append(quarantined, strings.TrimPrefix(raw, "QUARANTINED|"))
		case strings.HasPrefix(raw, "SKIP|"):
			skipped = append(skipped, strings.TrimPrefix(raw, "SKIP|"))
		}
	}
	return quarantined, skipped
}

//-------------------- DLP (dlp_scan.sh) --------------------

// Archivo con números de tarjeta válidos según Luhn, donde Masked nunca tiene el número completo
type DLPFinding struct {
	Path   string
	Count  int      //Números válidos encontrados en el archivo
	Masked []string //Hasta 3 ejemplos enmascarados, por ejemplo "4111 •••• •••• 1111"
}

// Texto que va en Finding.detail
func (f DLPFinding) Detail() string {
	word := "números Visa válidos"
	if f.Count == 1 {
		word = "número Visa válido"
	}
	return fmt.Sprintf("%d %s: %s", f.Count, word, strings.Join(f.Masked, ", "))
}

// Lectura de la salida de dlp_scan.sh, con la ruta y la coincidencia separadas por NUL
// Se quitan espacios y guiones, se descarta lo que no pasa Luhn y se agrupa por archivo
func ParseDLP(out []byte) []DLPFinding {
	var order []string
	byPath := map[string]*DLPFinding{}
	for _, line := range bytes.Split(out, []byte("\n")) {
		path, match, ok := bytes.Cut(line, []byte{0})
		if !ok {
			continue
		}
		digits := onlyDigits(string(match))
		if len(digits) != 16 || digits[0] != '4' || !Luhn(digits) {
			continue
		}
		p := string(path)
		f, exists := byPath[p]
		if !exists {
			f = &DLPFinding{Path: p}
			byPath[p] = f
			order = append(order, p)
		}
		f.Count++
		if len(f.Masked) < 3 {
			f.Masked = append(f.Masked, MaskCard(digits))
		}
	}
	findings := make([]DLPFinding, 0, len(order))
	for _, p := range order {
		findings = append(findings, *byPath[p])
	}
	return findings
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Validación del dígito verificador de una tarjeta
func Luhn(digits string) bool {
	if len(digits) < 2 {
		return false
	}
	sum, double := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// Tarjeta enmascarada con los primeros 4 y los últimos 4 dígitos visibles
func MaskCard(digits string) string {
	if len(digits) < 8 {
		return strings.Repeat("•", len(digits))
	}
	return digits[:4] + " •••• •••• " + digits[len(digits)-4:]
}

//-------------------- CheckLab (info.sh) --------------------

// Lectura de pares clave y valor, uno por línea
func ParseInfo(out []byte) map[string]string {
	info := map[string]string{}
	for _, raw := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(raw), "="); ok {
			info[k] = v
		}
	}
	return info
}
