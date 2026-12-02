package labssh

import (
	"context" //Plazos por operación
	"fmt"     //Errores
	"sync"    //Operaciones en paralelo sobre todas las VMs
	"time"    //Duraciones

	"c2/common" //EndSpan para el span del keepalive al bastión
)

//Operaciones completas que usan scan y hardening en modo vms
//No dependen de proto_gen, porque cada servicio traduce estos structs a sus mensajes gRPC y a sus
//eventos de Kafka

//-------------------- Hardening --------------------

// Ejecución de controls.sh check, que no cambia nada en la VM
func (c *Client) CheckControls(ctx context.Context, machineID string) ([]ControlLine, error) {
	res, err := c.Run(ctx, machineID, ScriptControls, []string{"check"}, nil)
	if err != nil {
		return nil, err
	}
	if err := res.Check(ctx, machineID, ScriptControls+" check"); err != nil {
		return nil, err
	}
	return ParseControls(res.Stdout)
}

// Tabla antes y después de ApplyHardening
type HardenResult struct {
	Controls    []ControlComparison
	ScoreBefore int
	Score       int   //Controles que pasan al final
	Total       int   //Controles evaluados (9)
	Modified    bool  //Indica si se corrió apply porque algo fallaba antes
	ApplyErr    error //Error de apply en algún control, con el detalle en el log, aunque la tabla sí es válida
}

// Indica si pasan los 9 controles, con lo que hardening_status queda en OK
func (h *HardenResult) AllPassed() bool { return h.Score == h.Total && h.Total > 0 }

// Revisión, corrección y nueva revisión, sin correr apply si todo pasaba desde antes
// Si apply sale con error en algún control igual se corre la revisión final, y la respuesta dice
// qué quedó corregido y qué no (ApplyErr) en lugar de un error sin tabla
// Un error de SSH sí aborta
func (c *Client) Harden(ctx context.Context, machineID string) (*HardenResult, error) {
	before, err := c.CheckControls(ctx, machineID)
	if err != nil {
		return nil, err
	}
	scoreBefore, total := Score(before)
	after := before
	var applyErr error
	if scoreBefore < total {
		res, err := c.Run(ctx, machineID, ScriptControls, []string{"apply", c.inv.ManagementIP}, nil)
		if err != nil {
			return nil, err
		}
		applyErr = res.Check(ctx, machineID, ScriptControls+" apply") //El stderr queda en el log
		if after, err = c.CheckControls(ctx, machineID); err != nil {
			return nil, err
		}
	}
	score, _ := Score(after)
	return &HardenResult{
		Controls:    CompareControls(before, after),
		ScoreBefore: scoreBefore,
		Score:       score,
		Total:       total,
		Modified:    scoreBefore < total,
		ApplyErr:    applyErr,
	}, nil
}

//-------------------- Escaneos --------------------

// Archivos revisados y los que coinciden con una firma
type MalwareScan struct {
	Files []FileHash
	Hits  []MalwareHit
}

// Ejecución de malware_scan.sh sobre los scan_paths y comparación con las firmas
func (c *Client) ScanMalware(ctx context.Context, machineID string) (*MalwareScan, error) {
	res, err := c.Run(ctx, machineID, ScriptMalware, c.inv.ScanPaths, nil)
	if err != nil {
		return nil, err
	}
	if err := res.Check(ctx, machineID, ScriptMalware); err != nil {
		return nil, err
	}
	files := ParseMalware(res.Stdout)
	return &MalwareScan{Files: files, Hits: MatchSignatures(files, c.sigs)}, nil
}

// Ejecución de dlp_scan.sh sobre los scan_paths, que solo devuelve números enmascarados que pasan Luhn
func (c *Client) ScanDLP(ctx context.Context, machineID string) ([]DLPFinding, error) {
	res, err := c.Run(ctx, machineID, ScriptDLP, c.inv.ScanPaths, nil)
	if err != nil {
		return nil, err
	}
	if err := res.Check(ctx, machineID, ScriptDLP); err != nil {
		return nil, err
	}
	return ParseDLP(res.Stdout), nil
}

//-------------------- Respuesta a incidentes --------------------

// Resultado de la contención
type Containment struct {
	Quarantined []string //Rutas originales movidas a /var/quarantine/c2/<event_id>/
	Skipped     []string //Ruta y motivo separados por una barra vertical, por ejemplo si ya no existía o cambió el hash
	Isolated    bool
}

// Cuarentena de los archivos detectados y aislamiento de la VM
// Es idempotente, porque si el evento de Kafka llega repetido los archivos ya no existen (Skipped)
// y el aislamiento no se duplica
// eventID es el event_id del MalwareScanCompleted y da nombre a la carpeta de cuarentena
func (c *Client) Contain(ctx context.Context, machineID, eventID string, hits []MalwareHit) (*Containment, error) {
	out := &Containment{}
	if len(hits) > 0 {
		res, err := c.Run(ctx, machineID, ScriptContain, []string{eventID}, EncodeContainInput(hits))
		if err != nil {
			return nil, err
		}
		if err := res.Check(ctx, machineID, ScriptContain); err != nil {
			return nil, err
		}
		out.Quarantined, out.Skipped = ParseContain(res.Stdout)
	}
	if err := c.Isolate(ctx, machineID); err != nil {
		return out, err
	}
	out.Isolated = true
	return out, nil
}

// Aislamiento de red, donde solo queda el SSH de gestión desde el bastión
func (c *Client) Isolate(ctx context.Context, machineID string) error {
	res, err := c.Run(ctx, machineID, ScriptIsolate, []string{c.inv.ManagementIP}, nil)
	if err != nil {
		return err
	}
	return res.Check(ctx, machineID, ScriptIsolate)
}

// Liberación del aislamiento, mientras los archivos de la cuarentena se quedan como evidencia
func (c *Client) Release(ctx context.Context, machineID string) error {
	res, err := c.Run(ctx, machineID, ScriptRelease, nil, nil)
	if err != nil {
		return err
	}
	return res.Check(ctx, machineID, ScriptRelease)
}

//-------------------- Laboratorio completo --------------------

// Resultado del reinicio de una VM
type ResetResult struct {
	MachineID string
	Scenario  string
	OK        bool
	Duration  time.Duration
	Err       error
}

// Reinicio de una VM a su escenario inicial con controls.sh reset
func (c *Client) ResetMachine(ctx context.Context, machineID string) error {
	m, ok := c.inv.Lookup(machineID)
	if !ok {
		return fmt.Errorf("la máquina %s no está en el inventario", machineID)
	}
	res, err := c.Run(ctx, machineID, ScriptControls, []string{"reset", c.inv.ManagementIP, m.Scenario}, nil)
	if err != nil {
		return err
	}
	return res.Check(ctx, machineID, ScriptControls+" reset")
}

// Reinicio de todas las VMs en paralelo, cada una con su propio plazo
// Si una falla, por ejemplo por estar apagada, las demás se reinician igual y el resultado trae
// el error de cada una
func (c *Client) ResetAll(ctx context.Context, perMachine time.Duration) []ResetResult {
	if perMachine <= 0 {
		perMachine = 45 * time.Second
	}
	results := make([]ResetResult, len(c.inv.Machines))
	var wg sync.WaitGroup
	for i, m := range c.inv.Machines {
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			mctx, cancel := context.WithTimeout(ctx, perMachine)
			defer cancel()
			start := time.Now()
			err := c.ResetMachine(mctx, m.ID)
			results[i] = ResetResult{MachineID: m.ID, Scenario: m.Scenario, OK: err == nil, Duration: time.Since(start), Err: err}
		}(i, m)
	}
	wg.Wait()
	return results
}

// Resultado de CheckLab para una VM
type MachineStatus struct {
	MachineID string
	IP        string
	Reachable bool
	Latency   time.Duration
	Hostname  string
	Kernel    string
	Uptime    string
	Err       error
}

// Revisión de que el bastión (GrosoGW) responda, con la conexión compartida, que se abre si no
// existe, y un keepalive, igual que hace dial cuando una VM no contesta
// No ejecuta nada en el bastión
// La IP es management_ip, la dirección del bastión en la red interna desde donde las VMs aceptan SSH
func (c *Client) CheckBastion(ctx context.Context, timeout time.Duration) MachineStatus {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ctx, span := tracer.Start(ctx, "ssh "+c.inv.Bastion.ID+" keepalive")
	st := MachineStatus{MachineID: c.inv.Bastion.ID, IP: c.inv.ManagementIP}
	start := time.Now()
	b, err := c.getBastion(ctx)
	if err == nil && !c.bastionAlive(b) {
		c.dropBastion(b) //La conexión guardada estaba muerta y la siguiente llamada abre otra
		err = fmt.Errorf("el bastión no contestó el keepalive")
	}
	st.Latency = time.Since(start)
	if err != nil {
		st.Err = fmt.Errorf("bastión %s (%s): %w", c.inv.Bastion.ID, c.inv.Bastion.Address, err)
	} else {
		st.Reachable = true
	}
	common.EndSpan(span, st.Err)
	return st
}

// Ejecución de info.sh en todas las VMs en paralelo para CheckLab, donde una VM apagada no
// bloquea a las demás
func (c *Client) CheckAll(ctx context.Context, perMachine time.Duration) []MachineStatus {
	if perMachine <= 0 {
		perMachine = 10 * time.Second
	}
	out := make([]MachineStatus, len(c.inv.Machines))
	var wg sync.WaitGroup
	for i, m := range c.inv.Machines {
		wg.Add(1)
		go func(i int, m Machine) {
			defer wg.Done()
			mctx, cancel := context.WithTimeout(ctx, perMachine)
			defer cancel()
			st := MachineStatus{MachineID: m.ID, IP: m.IP}
			start := time.Now()
			res, err := c.Run(mctx, m.ID, ScriptInfo, nil, nil)
			if err == nil {
				err = res.Check(mctx, m.ID, ScriptInfo)
			}
			st.Latency = time.Since(start)
			if err != nil {
				st.Err = err
			} else {
				info := ParseInfo(res.Stdout)
				st.Reachable = true
				st.Hostname, st.Kernel, st.Uptime = info["hostname"], info["kernel"], info["uptime"]
			}
			out[i] = st
		}(i, m)
	}
	wg.Wait()
	return out
}
