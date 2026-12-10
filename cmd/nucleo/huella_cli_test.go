//go:build testhooks

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// La huella de la política en la CLI (ADR-036). El algoritmo lo fijan los vectores en
// internal/policy/huella_test.go; aquí, que cada orden la da, la da igual que las demás y
// hace con ella lo que dice la ADR.

// vectorDeHuella es un caso de testdata/vectors/policy-fingerprint/fingerprint.json.
type vectorDeHuella struct {
	Name        string  `json:"name"`
	Text        string  `json:"text"`
	Valid       bool    `json:"valid"`
	JCS         string  `json:"jcs"`
	Fingerprint *string `json:"fingerprint"`
}

func vectoresDeHuella(t *testing.T) []vectorDeHuella {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "policy-fingerprint", "fingerprint.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []vectorDeHuella `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Cases
}

// escribe deja un fichero 0600 y devuelve su ruta.
func escribe(t *testing.T, dir, nombre, contenido string) string {
	t.Helper()
	ruta := filepath.Join(dir, nombre)
	if err := os.WriteFile(ruta, []byte(contenido), 0o600); err != nil {
		t.Fatal(err)
	}
	return ruta
}

// huellaPorCLI es `nucleo --json policy fingerprint` de un fichero.
func huellaPorCLI(t *testing.T, c *cli, ruta string) string {
	t.Helper()
	var js struct {
		OK          bool   `json:"ok"`
		Fingerprint string `json:"policy_fingerprint"`
	}
	if err := json.Unmarshal([]byte(c.mustRun("--json", "policy", "fingerprint", "--policy-file", ruta)), &js); err != nil {
		t.Fatal(err)
	}
	if !js.OK || len(js.Fingerprint) != 64 {
		t.Fatalf("policy fingerprint --json: %+v", js)
	}
	return js.Fingerprint
}

// TestPolicyFingerprintDaLaHuellaDeLosVectores: `policy fingerprint` da la huella del vector
// en --json y agrupada en texto, `policy canonical` da su JCS byte a byte, y una política
// inválida sale con 1 sin huella.
func TestPolicyFingerprintDaLaHuellaDeLosVectores(t *testing.T) {
	c := newCLI(t)
	for i, v := range vectoresDeHuella(t) {
		ruta := escribe(t, c.dir, "p.json", v.Text)
		if !v.Valid {
			out, _ := c.runWant(t, exitUsage, "policy", "fingerprint", "--policy-file", ruta)
			if strings.Contains(out, "huella") {
				t.Errorf("%s: una política inválida imprimió una huella:\n%s", v.Name, out)
			}
			c.runWant(t, exitUsage, "policy", "canonical", "--policy-file", ruta)
			continue
		}
		if got := huellaPorCLI(t, c, ruta); got != *v.Fingerprint {
			t.Errorf("%s: huella %s, el vector dice %s", v.Name, got, *v.Fingerprint)
		}
		if got := c.mustRun("policy", "canonical", "--policy-file", ruta); got != v.JCS {
			t.Errorf("%s: canonical\n got %q\nwant %q", v.Name, got, v.JCS)
		}
		if i == 0 {
			texto := c.mustRun("policy", "fingerprint", "--policy-file", ruta)
			h := *v.Fingerprint
			agrupada := h[0:8] + " " + h[8:16] + " " + h[16:24] + " " + h[24:32] + " " +
				h[32:40] + " " + h[40:48] + " " + h[48:56] + " " + h[56:64]
			if !strings.Contains(texto, "huella de la política: "+agrupada+"\n") {
				t.Errorf("el texto no da la huella agrupada:\n%s", texto)
			}
		}
	}
}

// TestPolicyUsoMal: sin subcomando, uno que no existe, sin --policy-file o con argumentos
// sueltos, código 1.
func TestPolicyUsoMal(t *testing.T) {
	c := newCLI(t)
	for _, args := range [][]string{
		{"policy"},
		{"policy", "hash", "--policy-file", "x"},
		{"policy", "fingerprint"},
		{"policy", "fingerprint", "--policy-file", ""},
		{"policy", "canonical", "--policy-file", "x", "suelto"},
		{"policy", "fingerprint", "--policy-file", filepath.Join(c.dir, "no-existe.json")},
	} {
		c.runWant(t, exitUsage, args...)
	}
}

// salidaVR es lo que estos tests miran de verify-receipt --json.
type salidaVR struct {
	OK       bool     `json:"ok"`
	Valid    bool     `json:"valid"`
	Reasons  []string `json:"reasons"`
	Huella   *string  `json:"policyFingerprint"`
	Esperada *string  `json:"expectedPolicyFingerprint"`
	Indice   *uint64  `json:"blockIndex"`
}

func verifyReceiptJSON(t *testing.T, c *cli, codigo int, args ...string) salidaVR {
	t.Helper()
	out, _ := c.runWant(t, codigo, append([]string{"--json", "verify-receipt"}, args...)...)
	var r salidaVR
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("verify-receipt --json no es un objeto (%v):\n%s", err, out)
	}
	return r
}

// TestVerifyReceiptExpectFingerprint (ADR-036, aceptación 2): policyFingerprint siempre; con
// --expect-fingerprint igual —escrita con mayúsculas y separadores— vale; distinta, no vale
// con policy_fingerprint_mismatch y código 2, también junto a otro motivo del recibo; mal
// formada, código 1.
func TestVerifyReceiptExpectFingerprint(t *testing.T) {
	c := newCLI(t)
	var bueno, malo vectorDeRecibo
	for _, v := range vectoresDeRecibo(t) {
		switch v.Name {
		case "valido-1-cosignature":
			bueno = v
		case "invalido-cosignature-duplicada":
			malo = v
		}
	}
	if bueno.Name == "" || malo.Name == "" {
		t.Fatal("faltan los vectores valido-1-cosignature o invalido-cosignature-duplicada")
	}
	rec, pol := ficherosDeVector(t, c.dir, bueno, false)
	h := huellaPorCLI(t, c, pol)

	r := verifyReceiptJSON(t, c, exitOK, "--receipt", rec, "--policy-file", pol)
	if !r.Valid || r.Huella == nil || *r.Huella != h || r.Esperada != nil {
		t.Fatalf("sin --expect-fingerprint: %+v", r)
	}

	// La misma huella, como la copiaría alguien de un PDF: mayúsculas, grupos separados por
	// espacios no separables y un salto de línea en medio.
	tecleada := strings.ToUpper(h[:32]) + "\n" + h[32:40] + "\u00a0" + h[40:]
	r = verifyReceiptJSON(t, c, exitOK, "--receipt", rec, "--policy-file", pol, "--expect-fingerprint", tecleada)
	if !r.Valid || r.Esperada == nil || *r.Esperada != h {
		t.Fatalf("con la huella buena: %+v", r)
	}

	otra := strings.Repeat("0", 64)
	r = verifyReceiptJSON(t, c, exitVerify, "--receipt", rec, "--policy-file", pol, "--expect-fingerprint", otra)
	if r.Valid || r.OK || len(r.Reasons) != 1 || r.Reasons[0] != motivoHuellaDistinta || r.Indice != nil {
		t.Fatalf("con otra huella: %+v", r)
	}
	texto, _ := c.runWant(t, exitVerify, "verify-receipt", "--receipt", rec, "--policy-file", pol, "--expect-fingerprint", otra)
	if !strings.Contains(texto, "no es la de tu contrato") || !strings.Contains(texto, "huella esperada") {
		t.Errorf("el texto de la huella distinta:\n%s", texto)
	}

	// Un recibo que además no verifica: los dos motivos.
	recMalo, polMalo := ficherosDeVector(t, c.dir, malo, false)
	r = verifyReceiptJSON(t, c, exitVerify, "--receipt", recMalo, "--policy-file", polMalo, "--expect-fingerprint", otra)
	if r.Valid || len(r.Reasons) != 2 || r.Reasons[0] != motivoHuellaDistinta || r.Reasons[1] == motivoHuellaDistinta {
		t.Fatalf("recibo malo y huella distinta: %+v", r)
	}
	r = verifyReceiptJSON(t, c, exitVerify, "--receipt", recMalo, "--policy-file", polMalo, "--expect-fingerprint", huellaPorCLI(t, c, polMalo))
	if r.Valid || len(r.Reasons) != 1 || r.Reasons[0] == motivoHuellaDistinta || r.Huella == nil {
		t.Fatalf("recibo malo con la huella buena: %+v", r)
	}

	for _, mal := range []string{h[:63], h + "0", h[:63] + "g", "0x" + h[:62], h[:16], h[:32] + "-" + h[32:], h[:32] + "\u2003" + h[32:]} {
		c.runWant(t, exitUsage, "verify-receipt", "--receipt", rec, "--policy-file", pol, "--expect-fingerprint", mal)
	}
}

// TestVerifyReceiptHuellaDistintaSinSignerKey (H8 de la revisión B del 2026-12-09): el «no
// coincide» manda. Con una política sin signerKey y una huella esperada distinta, código 2 con
// policy_fingerprint_mismatch y la huella —como TS y PHP—, no el error de uso de la signerKey;
// con la huella igual, o sin esperada, el error de uso de siempre (código 1).
func TestVerifyReceiptHuellaDistintaSinSignerKey(t *testing.T) {
	c := newCLI(t)
	var bueno vectorDeRecibo
	for _, v := range vectoresDeRecibo(t) {
		if v.Name == "valido-1-cosignature" {
			bueno = v
		}
	}
	if bueno.Name == "" {
		t.Fatal("falta el vector valido-1-cosignature")
	}
	bueno.Policy.SignerKey = ""
	bueno.Name += "-sin-signerkey"
	rec, pol := ficherosDeVector(t, c.dir, bueno, false)
	h := huellaPorCLI(t, c, pol)
	otra := strings.Repeat("0", 64)

	r := verifyReceiptJSON(t, c, exitVerify, "--receipt", rec, "--policy-file", pol, "--expect-fingerprint", otra)
	if r.Valid || r.OK || len(r.Reasons) != 1 || r.Reasons[0] != motivoHuellaDistinta || r.Huella == nil || *r.Huella != h {
		t.Fatalf("huella distinta sin signerKey: %+v", r)
	}
	texto, _ := c.runWant(t, exitVerify, "verify-receipt", "--receipt", rec, "--policy-file", pol, "--expect-fingerprint", otra)
	if !strings.Contains(texto, "no es la de tu contrato") || !strings.Contains(texto, "signerKey") {
		t.Errorf("el texto tiene que decir la huella distinta y que falta signerKey:\n%s", texto)
	}
	c.runWant(t, exitUsage, "verify-receipt", "--receipt", rec, "--policy-file", pol, "--expect-fingerprint", h)
	c.runWant(t, exitUsage, "verify-receipt", "--receipt", rec, "--policy-file", pol)
}

// TestSyncImprimeLaHuella (ADR-036, decisión 4): sync da la huella de la política que
// propone; con un fichero que no trae logMLDSAKey, la propuesta es otra política y da
// también la del fichero, diciendo por qué; con el fichero completo, una sola.
func TestSyncImprimeLaHuella(t *testing.T) {
	c := newCLI(t)
	c.initLedger()
	c.sealFile(`{"x":1}`)
	url, name, key := startTestWitness(t, c.logPubKey(t))

	var js struct {
		Policy   policyDoc `json:"policy"`
		Huella   *string   `json:"policy_fingerprint"`
		Fichero  *string   `json:"policy_file_fingerprint"`
		Atestado bool      `json:"attested"`
	}
	lee := func(out string) {
		t.Helper()
		js.Policy, js.Huella, js.Fichero = policyDoc{}, nil, nil
		if err := json.Unmarshal([]byte(out), &js); err != nil {
			t.Fatal(err)
		}
	}
	impresa := func() string {
		t.Helper()
		raw, _ := json.Marshal(js.Policy)
		return escribe(t, c.dir, "impresa.json", string(raw))
	}

	lee(c.mustRun("--json", "sync", "--witness", url, "--witness-name", name, "--witness-key", key))
	if js.Huella == nil || *js.Huella != huellaPorCLI(t, c, impresa()) || js.Fichero != nil {
		t.Fatalf("sync con banderas: huella %v, fichero %v", js.Huella, js.Fichero)
	}

	sinClave := politicaCon(t, c, "sin-clave.json", url, name, key, "")
	lee(c.mustRun("--json", "sync", "--witness", url, "--policy-file", sinClave))
	if js.Huella == nil || js.Fichero == nil || *js.Fichero != huellaPorCLI(t, c, sinClave) ||
		*js.Huella != huellaPorCLI(t, c, impresa()) || *js.Huella == *js.Fichero {
		t.Fatalf("sync con un fichero sin logMLDSAKey: huella %v, fichero %v", js.Huella, js.Fichero)
	}
	texto := c.mustRun("sync", "--witness", url, "--policy-file", sinClave)
	if !strings.Contains(texto, "huella de tu fichero de política") || !strings.Contains(texto, "logMLDSAKey a tu fichero") {
		t.Errorf("el texto no explica las dos huellas:\n%s", texto)
	}

	completa := impresa()
	lee(c.mustRun("--json", "sync", "--witness", url, "--policy-file", completa))
	if js.Huella == nil || *js.Huella != huellaPorCLI(t, c, completa) || js.Fichero != nil {
		t.Fatalf("sync con la política completa: huella %v, fichero %v", js.Huella, js.Fichero)
	}
	if texto := c.mustRun("sync", "--witness", url, "--policy-file", completa); !strings.Contains(texto, "huella de la política: ") {
		t.Errorf("el texto no da la huella:\n%s", texto)
	}
}

// TestReconcileImprimeLaHuella (ADR-036, aceptación 3): reconcile da la huella de la política
// con la que reconcilió, en --json y en una línea de texto; sin --policy-file, null.
func TestReconcileImprimeLaHuella(t *testing.T) {
	c := newCLI(t)
	c.initLedger()
	c.sealFile(`{"venta":"001"}`)
	url, name, key := startTestWitness(t, c.logPubKey(t))
	pol := politicaCon(t, c, "politica.json", url, name, key, clavePQDelLedger(t, c))
	c.mustRun("sync", "--witness", url, "--policy-file", pol)
	vivos := ficheroVivo(t, c.dir, 0, `{"venta":"001"}`)

	var js struct {
		Huella *string `json:"policy_fingerprint"`
	}
	if err := json.Unmarshal([]byte(c.mustRun("--json", "reconcile", "--source", vivos, "--policy-file", pol)), &js); err != nil {
		t.Fatal(err)
	}
	h := huellaPorCLI(t, c, pol)
	if js.Huella == nil || *js.Huella != h {
		t.Fatalf("reconcile --json: policy_fingerprint %v, la de la política %s", js.Huella, h)
	}
	if texto := c.mustRun("reconcile", "--source", vivos, "--policy-file", pol); !strings.Contains(texto, "huella de la política: "+h[:8]+" ") {
		t.Errorf("el texto no da la huella:\n%s", texto)
	}

	js.Huella = nil
	out := c.mustRun("--json", "reconcile", "--source", vivos, "--witness-name", name, "--witness-key", key)
	var crudo map[string]any
	if err := json.Unmarshal([]byte(out), &crudo); err != nil {
		t.Fatal(err)
	}
	if v, ok := crudo["policy_fingerprint"]; !ok || v != nil {
		t.Fatalf("sin --policy-file, policy_fingerprint tiene que ser null: %v (%v)", v, ok)
	}
}
