package receipt

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/nucleoledger/nucleo/internal/proof"
)

// DIFERENCIAL Go ↔ TypeScript (C.4 del Sprint 7c).
//
// Genera un catálogo de mutaciones del recibo golden y anota el veredicto de GO
// en cada una. Un script del SDK —sdk/ts/scripts/diferencial.mjs— pasa el mismo
// catálogo por el verificador de TypeScript y falla si algún veredicto difiere.
// Lo ejecuta el job `diferencial` del CI.
//
// Por qué existe: los vectores compartidos solo prueban que las implementaciones
// coinciden en ACEPTAR. La auditoría adversarial encontró cuatro entradas en las
// que Go aceptaba y TypeScript rechazaba, y ninguna suite las miraba. Una
// divergencia de veredicto es un bug aunque el recibo sea basura: dos
// verificadores que no opinan lo mismo son dos verificadores en los que no se
// puede confiar por igual.
//
// Cómo añadir mutaciones: una entrada más en catalogoDeMutaciones. El nombre es
// lo que se ve en el CI cuando falla; que diga qué se tocó. El test normal
// (sin NUCLEO_DIFERENCIAL_OUT) solo comprueba que el catálogo se genera y que el
// recibo intacto es el único que Go acepta salvo los casos marcados.

// mutacion es un caso del catálogo, con el veredicto de Go ya anotado.
type mutacion struct {
	Nombre  string `json:"nombre"`
	Receipt string `json:"receipt"`
	GoValid bool   `json:"go_valid"`
	GoErr   string `json:"go_err,omitempty"`
	// Dictamen es lo que Go AFIRMA del recibo, no solo si lo acepta. Comparar el
	// booleano acreditaba "los dos aceptan o los dos rechazan"; no acreditaba que los
	// dos lean la misma política, cuenten los mismos testigos o den la misma fecha
	// (cuarta auditoría). Dos verificadores que aceptan el mismo recibo y difieren en
	// el tiempo demostrable son dos verificadores distintos.
	Dictamen dictamen `json:"go_dictamen"`
}

// dictamen es el veredicto estructurado, con la forma que el script de TypeScript
// reconstruye desde su Result.
type dictamen struct {
	Valid bool `json:"valid"`
	// Categoria clasifica el MOTIVO del rechazo con un vocabulario compartido.
	Categoria    string   `json:"categoria,omitempty"`
	DeclaredTime string   `json:"declared_time,omitempty"`
	ProvableTime string   `json:"provable_time,omitempty"`
	BlockIndex   string   `json:"block_index,omitempty"`
	Recipient    string   `json:"recipient,omitempty"`
	SignerPubKey string   `json:"signer_pubkey,omitempty"`
	Cosigners    []string `json:"cosigners"`
	Ignored      []string `json:"ignored"`
	Checkpoint   string   `json:"checkpoint,omitempty"`
	// LogMLDSA es Result.LogMLDSA de un recibo válido (Sprint 32): "verified",
	// "present-unverified" o "absent".
	LogMLDSA string `json:"log_mldsa,omitempty"`
}

// categoriaDe traduce un error de Go al vocabulario compartido del diferencial.
func categoriaDe(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, proof.ErrPolicy):
		return "policy"
	// Los dos de ML-DSA-44 (ADR-034), con el nombre del motivo de los vectores: el
	// diferencial los necesita para la divergencia declarada.
	case errors.Is(err, proof.ErrMLDSASignature):
		return "mldsa_signature_invalid"
	case errors.Is(err, proof.ErrMLDSAMissing):
		return "mldsa_signature_missing"
	case errors.Is(err, ErrTextMismatch):
		return "text"
	case errors.Is(err, ErrUnexpectedSigner):
		return "signer"
	case errors.Is(err, ErrIndexMismatch), errors.Is(err, proof.ErrIndex):
		return "index"
	case errors.Is(err, proof.ErrQuorum):
		return "quorum"
	case errors.Is(err, proof.ErrInclusion):
		return "inclusion"
	case errors.Is(err, proof.ErrOrigin):
		return "origin"
	case errors.Is(err, ErrBlockSignature), errors.Is(err, ErrReceiptSignature),
		errors.Is(err, ErrNoReceiptSignature), errors.Is(err, proof.ErrSignature):
		return "signature"
	case errors.Is(err, ErrFormat), errors.Is(err, proof.ErrFormat):
		return "format"
	default:
		return "other"
	}
}

// dictamenDe construye el veredicto estructurado de un recibo bajo una política.
func dictamenDe(data []byte, pol proof.Policy) dictamen {
	d := dictamen{Cosigners: []string{}, Ignored: []string{}}
	r, err := Parse(data, pol)
	if err != nil {
		d.Categoria = categoriaDe(err)
		return d
	}
	res, err := r.Verify(pol)
	if err != nil {
		d.Categoria = categoriaDe(err)
		return d
	}
	d.Valid = true
	d.DeclaredTime = r.Header.Timestamp
	d.BlockIndex = strconv.FormatUint(r.Header.Index, 10)
	d.Recipient = r.Recipient
	d.SignerPubKey = r.Header.SignerPubKey
	if len(res.Cosigners) > 0 {
		d.ProvableTime = res.ProvableTime.UTC().Format(timeLayout)
		d.Cosigners = res.Cosigners
	}
	if len(res.IgnoredSigs) > 0 {
		d.Ignored = res.IgnoredSigs
	}
	d.Checkpoint = fmt.Sprintf("%s/%d/%x", res.Checkpoint.Origin, res.Checkpoint.Size, res.Checkpoint.RootHash)
	d.LogMLDSA = res.LogMLDSA
	return d
}

// catalogoDeMutaciones aplica al recibo base todas las transformaciones que un
// atacante perezoso, un editor de texto o un correo electrónico podrían aplicar.
func catalogoDeMutaciones(base string) []mutacion {
	lineas := strings.Split(base, "\n")
	var out []mutacion
	add := func(nombre, r string) { out = append(out, mutacion{Nombre: nombre, Receipt: r}) }

	add("intacto", base)
	for i := range lineas {
		et := fmt.Sprintf("%d %.24q", i, lineas[i])
		cp := func() []string { return append([]string{}, lineas...) }

		sin := cp()
		add("borra linea "+et, strings.Join(append(sin[:i:i], sin[i+1:]...), "\n"))

		dup := cp()
		add("duplica linea "+et, strings.Join(append(dup[:i+1:i+1], append([]string{lineas[i]}, dup[i+1:]...)...), "\n"))

		ins := cp()
		add("linea en blanco antes de "+et, strings.Join(append(ins[:i:i], append([]string{""}, ins[i:]...)...), "\n"))

		sp := cp()
		sp[i] += " "
		add("espacio al final de "+et, strings.Join(sp, "\n"))

		cr := cp()
		cr[i] += "\r"
		add("CR al final de "+et, strings.Join(cr, "\n"))
	}
	// Espacio en blanco en el CENTRO de cada línea base64 (Sprint 38b, el hallazgo del
	// fuzzer en el ci #104): la firma del bloque, la del emisor, los nodos, la raíz del
	// checkpoint y cada línea de firma de la nota. Al final de la línea ya estaba arriba;
	// en medio es donde el decodificador de Go (\r, \n) y atob (todos) se los saltaban.
	for i, l := range lineas {
		pre, b64 := segmentoBase64(l)
		if b64 == "" {
			continue
		}
		m := len(b64) / 2
		if m%4 == 0 {
			m++ // la primera mitad nunca es por sí sola un base64 bien formado
		}
		for _, ws := range []string{"\r", "\n", " ", "\t", "\f"} {
			mut := append([]string{}, lineas...)
			mut[i] = pre + b64[:m] + ws + b64[m:]
			add(fmt.Sprintf("%q en medio del base64 de la linea %d %.24q", ws, i, l), strings.Join(mut, "\n"))
		}
	}
	acc := ""
	for i, l := range lineas[:len(lineas)-1] {
		acc += l + "\n"
		add(fmt.Sprintf("truncado tras linea %d", i), acc)
	}
	add("sin salto final", strings.TrimSuffix(base, "\n"))
	add("doble salto final", base+"\n")
	for p := 0; p < len(base); p += 97 {
		b := []byte(base)
		b[p] ^= 0x20
		add(fmt.Sprintf("byte %d xor 0x20", p), string(b))
	}
	return out
}

// pareceBase64 reconoce una línea de base64 estándar con relleno, sin decodificarla: el
// catálogo no usa el decodificador que prueba. Ocho caracteres como mínimo, para que
// ninguna línea corta del texto (un índice, un tamaño) pase por base64.
var pareceBase64 = regexp.MustCompile(`^[A-Za-z0-9+/]{6,}[A-Za-z0-9+/=]{2}$`)

// segmentoBase64 parte una línea del recibo en lo que va antes del base64 y el base64:
// la línea entera (firma del bloque, nodos, raíz) o lo que sigue al último espacio de una
// línea de firma «— <nombre> <base64>» (la del emisor y las de la nota). "" si no hay.
func segmentoBase64(l string) (string, string) {
	pre, b64 := "", l
	if strings.HasPrefix(l, "— ") {
		sp := strings.LastIndex(l, " ")
		pre, b64 = l[:sp+1], l[sp+1:]
	}
	if len(b64)%4 != 0 || !pareceBase64.MatchString(b64) || strings.Contains(strings.TrimRight(b64, "="), "=") {
		return "", ""
	}
	return pre, b64
}

type politicaVector struct {
	Origin    string            `json:"origin"`
	LogKey    string            `json:"log_key"`
	SignerKey string            `json:"signer_key"`
	Witnesses map[string]string `json:"witnesses"`
	Quorum    int               `json:"quorum"`
	// LogMLDSAKey es la clave ML-DSA-44 del log de los recibos 0.8-draft, o "".
	LogMLDSAKey string `json:"log_mldsa_key"`
}

// mutacionConPolitica es una entrada del catálogo: cada caso lleva su política,
// porque el catálogo recorre TODOS los vectores válidos —once: tamaños 1, 2, 4,
// 5, 8 y 9 con índices 0 y último, y el destinatario que imita una firma— y cada
// uno tiene la suya.
type mutacionConPolitica struct {
	mutacion
	Vector string         `json:"vector"`
	Policy map[string]any `json:"policy"`
	// GoHuella es la huella de esa política según Go (ADR-036, Sprint 47): el policyFingerprint
	// del resultado de TS y de PHP tiene que ser este, valga o no el recibo.
	GoHuella string `json:"go_huella"`
}

func TestDiferencialGeneraCatalogo(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "vectors", "receipt", "valido-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("sin vectores válidos: %v", err)
	}
	var catalogo []mutacionConPolitica
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Name     string         `json:"name"`
			Receipt  string         `json:"receipt"`
			Policy   politicaVector `json:"policy"`
			Requires string         `json:"requires"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		// Los 0.8-draft (ADR-034) entran desde el Sprint 32 (Sprint D), con su logMLDSAKey:
		// los tres verificadores la leen, y la divergencia declarada de la decisión 5 la
		// juzga scripts/diferencial.mjs.
		if v.Requires != "" && v.Requires != "0.8-draft" {
			t.Fatalf("%s: requires %q, una versión que este test no conoce", v.Name, v.Requires)
		}
		pol := proof.Policy{Origin: v.Policy.Origin, Quorum: v.Policy.Quorum,
			Witnesses: map[string]ed25519.PublicKey{}}
		if pol.LogKey, err = hex.DecodeString(v.Policy.LogKey); err != nil {
			t.Fatal(err)
		}
		if pol.SignerKey, err = hex.DecodeString(v.Policy.SignerKey); err != nil {
			t.Fatal(err)
		}
		for n, h := range v.Policy.Witnesses {
			if pol.Witnesses[n], err = hex.DecodeString(h); err != nil {
				t.Fatal(err)
			}
		}
		polJSON := map[string]any{
			"origin": v.Policy.Origin, "logKey": v.Policy.LogKey, "signerKey": v.Policy.SignerKey,
			"witnesses": v.Policy.Witnesses, "quorum": v.Policy.Quorum,
		}
		if v.Policy.LogMLDSAKey != "" {
			if pol.LogMLDSAKey, err = hex.DecodeString(v.Policy.LogMLDSAKey); err != nil {
				t.Fatal(err)
			}
			polJSON["logMLDSAKey"] = v.Policy.LogMLDSAKey
		}

		huella := huellaDeJSON(t, polJSON)
		casos := catalogoDeMutaciones(v.Receipt)
		aceptados := 0
		for i := range casos {
			casos[i].Dictamen = dictamenDe([]byte(casos[i].Receipt), pol)
			r, err := Parse([]byte(casos[i].Receipt), pol)
			if err == nil {
				_, err = r.Verify(pol)
			}
			if err != nil {
				casos[i].GoErr = err.Error()
			} else {
				casos[i].GoValid = true
				aceptados++
			}
			catalogo = append(catalogo, mutacionConPolitica{mutacion: casos[i], Vector: v.Name, Policy: polJSON, GoHuella: huella})
		}
		// Go solo acepta el recibo intacto y su copia truncada tras la última línea,
		// que es el mismo recibo. Cualquier otra aceptación es una representación
		// alternativa del mismo recibo, que es lo que C.3 prohíbe.
		if aceptados != 2 {
			for _, c := range casos {
				if c.GoValid {
					t.Errorf("%s: Go acepta: %s", v.Name, c.Nombre)
				}
			}
			t.Fatalf("%s: Go acepta %d mutaciones; solo debe aceptar el intacto y su copia", v.Name, aceptados)
		}
	}

	// Segundo catálogo: las mutaciones de nota re-firmadas por el emisor.
	refirmados := catalogoRefirmado(t)
	catalogo = append(catalogo, refirmados...)

	out := os.Getenv("NUCLEO_DIFERENCIAL_OUT")
	if out == "" {
		t.Logf("%d mutaciones sobre %d vectores; NUCLEO_DIFERENCIAL_OUT no está definido, no se escribe el catálogo",
			len(catalogo), len(files))
		return
	}
	salida := map[string]any{"casos": catalogo}
	// Tercer catálogo: mutaciones de la política (ADR-018 E).
	escribirCatalogoDePoliticas(t, salida)
	enc, err := json.MarshalIndent(salida, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, enc, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d mutaciones sobre %d vectores escritas en %s", len(catalogo), len(files), out)
}
