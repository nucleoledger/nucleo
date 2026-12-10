package policy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Los vectores de la huella (ADR-036, PROTOCOL 0.10-draft §3.4) los calcula
// testdata/vectors/policy-fingerprint/generar.py con una JCS independiente y hashlib. Estos
// tests LEEN lo esperado de ahí: ningún valor se recalcula con el código bajo prueba.

type casoHuella struct {
	Name        string  `json:"name"`
	Text        string  `json:"text"`
	Valid       bool    `json:"valid"`
	JCS         string  `json:"jcs"`
	Fingerprint *string `json:"fingerprint"`
	Reason      string  `json:"reason"`
}

type vectoresHuella struct {
	Requires         string       `json:"requires"`
	Cases            []casoHuella `json:"cases"`
	DomainSeparation struct {
		Fingerprint string `json:"fingerprint"`
		FileSHA256  string `json:"file_sha256"`
		JCSSHA256   string `json:"jcs_sha256"`
		Label       string `json:"label"`
	} `json:"domain_separation"`
}

type casoNormalizacion struct {
	Name       string  `json:"name"`
	Input      string  `json:"input"`
	Valid      bool    `json:"valid"`
	Normalized *string `json:"normalized"`
}

func leeVector(t *testing.T, nombre string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "policy-fingerprint", nombre))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

// TestHuellaVectores: cada política válida da la JCS y la huella del vector; cada inválida,
// el error de su vector y ninguna huella.
func TestHuellaVectores(t *testing.T) {
	var v vectoresHuella
	leeVector(t, "fingerprint.json", &v)
	if v.Requires != "0.10-draft" || len(v.Cases) != 51 {
		t.Fatalf("vector inesperado: requires %q, %d casos", v.Requires, len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			f, err := Parse([]byte(c.Text))
			h, errH := Fingerprint([]byte(c.Text))
			if !c.Valid {
				if err == nil || errH == nil || h != "" {
					t.Fatalf("una política inválida dio huella %q (err %v)", h, err)
				}
				if Motivo(err) != c.Reason {
					t.Fatalf("motivo %v, el vector dice %q", err, c.Reason)
				}
				return
			}
			if err != nil || errH != nil {
				t.Fatalf("política válida rechazada: %v", err)
			}
			if got := string(f.Canonical()); got != c.JCS {
				t.Fatalf("JCS\n got %s\nwant %s", got, c.JCS)
			}
			if c.Fingerprint == nil || h != *c.Fingerprint || f.Fingerprint() != *c.Fingerprint {
				t.Fatalf("huella %s, el vector dice %v", h, c.Fingerprint)
			}
		})
	}
}

// TestHuellaSeparacionDeDominio: la huella no es el sha256 del fichero ni el de la JCS sin la
// etiqueta, y la etiqueta es la del vector.
func TestHuellaSeparacionDeDominio(t *testing.T) {
	var v vectoresHuella
	leeVector(t, "fingerprint.json", &v)
	d := v.DomainSeparation
	if d.Label != EtiquetaHuella {
		t.Fatalf("etiqueta %q, el vector dice %q", EtiquetaHuella, d.Label)
	}
	for _, c := range v.Cases {
		if c.Name != "politica-valida-minima" {
			continue
		}
		h, err := Fingerprint([]byte(c.Text))
		if err != nil || h != d.Fingerprint || h == d.FileSHA256 || h == d.JCSSHA256 {
			t.Fatalf("huella %s (err %v); vector %+v", h, err, d)
		}
		return
	}
	t.Fatal("falta valida-minima")
}

// TestNormalizeFingerprintVectores: cada huella tecleada da la normalizada del vector o
// ErrHuella.
func TestNormalizeFingerprintVectores(t *testing.T) {
	var v struct {
		Cases []casoNormalizacion `json:"cases"`
	}
	leeVector(t, "normalizacion.json", &v)
	if len(v.Cases) != 27 {
		t.Fatalf("%d casos, se esperaban 27", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := NormalizeFingerprint(c.Input)
			if !c.Valid {
				if !errors.Is(err, ErrHuella) {
					t.Fatalf("%q dio %q, %v; tenía que ser ErrHuella", c.Input, got, err)
				}
				return
			}
			if err != nil || c.Normalized == nil || got != *c.Normalized {
				t.Fatalf("%q dio %q, %v; el vector dice %v", c.Input, got, err, c.Normalized)
			}
		})
	}
}

// TestGrouped: la presentación de ADR-036, decisión 3, escrita a mano.
func TestGrouped(t *testing.T) {
	const h = "9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a"
	const want = "9c2dbd81 5a5c2a1a efbd5d22 db3f81c9 282e7d0d de32c90c 664ea4b2 c5a4463a"
	if got := Grouped(h); got != want {
		t.Fatalf("Grouped = %q", got)
	}
}

// TestHuellaSinParseEsVacia: un File que no salió de Parse no tiene árbol validado, y no
// inventa una huella re-serializando el modelo.
func TestHuellaSinParseEsVacia(t *testing.T) {
	f := &File{Origin: "o", LogKey: "5e423033044f56a13a686799487bcbfa63dd1e39204cec27dd39a26daa615628",
		Witnesses: map[string]string{"w": "dd7e84d010aed28a416e928f50c4c09ac0f94a8f5b346548168bddb61cdb7263"}, Quorum: 1}
	if f.Fingerprint() != "" || f.Canonical() != nil {
		t.Fatal("un File construido a mano dio huella")
	}
}

// TestHuellaYPoliticaDeVerificacionDelMismoFile: la huella y la política con la que se
// verifica salen del MISMO File (enmienda de ADR-036 del 2026-12-09). ProofPolicy y
// WitnessPolicy copian los mapas: cambiar el de la política de verificación que
// devolvieron no cambia File.Witnesses, ni la segunda que se pida, ni la huella.
func TestHuellaYPoliticaDeVerificacionDelMismoFile(t *testing.T) {
	var v vectoresHuella
	leeVector(t, "fingerprint.json", &v)
	for _, c := range v.Cases {
		if !c.Valid {
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			f, err := Parse([]byte(c.Text))
			if err != nil {
				t.Fatal(err)
			}
			antes := len(f.Witnesses)
			pp := f.ProofPolicy()
			for n := range pp.Witnesses {
				delete(pp.Witnesses, n)
			}
			pp.Witnesses["otro.example"] = make([]byte, 32)
			pp.Quorum = 0
			wp := f.WitnessPolicy()
			for n := range wp.Witnesses {
				delete(wp.Witnesses, n)
			}
			wp.Witnesses["otro.example"] = make([]byte, 32)
			if len(f.Witnesses) != antes || f.Witnesses["otro.example"] != "" {
				t.Fatalf("cambiar la política de verificación cambió File.Witnesses: %v", f.Witnesses)
			}
			if otra := f.ProofPolicy(); len(otra.Witnesses) != antes || otra.Quorum != f.Quorum {
				t.Fatalf("la segunda ProofPolicy salió cambiada: %d testigos, quorum %d", len(otra.Witnesses), otra.Quorum)
			}
			if f.Fingerprint() != *c.Fingerprint {
				t.Fatalf("la huella cambió: %s, el vector dice %s", f.Fingerprint(), *c.Fingerprint)
			}
		})
	}
}

// TestNormalizeRechazaLaHuellaDeLaEtiquetaSola: el valor sale del vector, no de la constante, y
// el mensaje dice qué es y qué falló (enmienda de ADR-036 del 2026-12-10).
func TestNormalizeRechazaLaHuellaDeLaEtiquetaSola(t *testing.T) {
	var v struct {
		RejectedLabelOnly string `json:"rejected_label_only"`
	}
	leeVector(t, "normalizacion.json", &v)
	if v.RejectedLabelOnly != HuellaDeEtiquetaSola {
		t.Fatalf("la constante %s no es la del vector %s", HuellaDeEtiquetaSola, v.RejectedLabelOnly)
	}
	_, err := NormalizeFingerprint(Grouped(v.RejectedLabelOnly))
	if !errors.Is(err, ErrHuella) || !strings.Contains(err.Error(), "política vacía") || !strings.Contains(err.Error(), "falló") {
		t.Fatalf("la huella de la etiqueta sola: %v", err)
	}
}
