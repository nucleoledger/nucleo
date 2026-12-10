package policy

// La huella de la política (ADR-036, PROTOCOL 0.10-draft §3.4).
//
// La huella sale SIEMPRE de la JCS del árbol JSON que validó el lector estricto, guardada al
// leer (aceptación de ADR-036, decisión 4), y nunca de volver a serializar File: el modelo
// interno ya decodificó cortes y claves, y cualquier diferencia entre cómo lo vuelven a
// escribir Go, TypeScript y PHP daría tres huellas para una política. El árbol, en cambio,
// es lo que había en el documento, sin repetidos (los rechazó el lector) y con los escapes
// ya deshechos: su JCS es única.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nucleoledger/nucleo/internal/estricto"
	"github.com/nucleoledger/nucleo/internal/jcs"
)

// EtiquetaHuella es el prefijo de separación de dominio de la huella: los 38 bytes ASCII de
// la etiqueta y un salto de línea. La separa del sha256 de un fichero y de cualquier otro
// SHA-256 de una JCS (un payload_hash también lo es), como el key ID de la ML-DSA-44.
const EtiquetaHuella = "nucleoledger.com/policy-fingerprint@v1\n"

// HuellaDeEtiquetaSola es SHA-256(EtiquetaHuella) sin política: lo que da la receta de
// ADR-036 cuando el cálculo de la JCS falla sin que nadie lo vea. Nunca es la huella de una
// política (haría falta una colisión de SHA-256), así que como huella esperada es un error de
// uso (enmienda de ADR-036 del 2026-12-10). Sale de los vectores, no de este código:
// testdata/vectors/policy-fingerprint/normalizacion.json, rejected_label_only.
const HuellaDeEtiquetaSola = "f05812c5c4b7a8fd0a33b89af6150015a3440fee0254488cc426369fe877af51"

// ErrHuella es la causa de una huella tecleada mal formada: un error de uso, nunca un «no
// coincide» (§3.4).
var ErrHuella = errors.New("huella mal formada")

// separadoresDeHuella son los únicos caracteres que se quitan de una huella tecleada
// (enmienda de ADR-036 del 2026-12-02): espacio, tabulador, LF, CR y los dos espacios no
// separables que trae copiar de un PDF. Ni unicode.IsSpace ni ningún otro conjunto: el de
// TypeScript y el de PHP son estos mismos seis.
var separadoresDeHuella = map[rune]bool{
	0x0020: true, 0x0009: true, 0x000A: true, 0x000D: true, 0x00A0: true, 0x202F: true,
}

// canonica es la JCS del árbol validado.
func canonica(obj []estricto.Miembro) ([]byte, error) {
	b, err := jcs.Marshal(generico(obj))
	if err != nil {
		// No ocurre con una política válida: solo hay cadenas UTF-8 válidas, enteros y
		// objetos. Si ocurriera, mejor rechazar que dar una huella dudosa.
		return nil, fmt.Errorf("%w: no se pudo canonicalizar: %w", ErrPolicy, err)
	}
	return b, nil
}

// generico convierte el árbol del lector en la forma que serializa internal/jcs. Los números
// van como json.Number con su literal: en una política válida son enteros naturales (quorum
// y los cortes, ≤ 2^53 − 1), que la JCS escribe tal cual.
func generico(obj []estricto.Miembro) map[string]any {
	m := make(map[string]any, len(obj))
	for _, x := range obj {
		switch x.Valor.Tipo {
		case 's':
			m[x.Nombre] = x.Valor.Cadena
		case 'n':
			m[x.Nombre] = json.Number(x.Valor.Numero)
		case 'o':
			m[x.Nombre] = generico(x.Valor.Objeto)
		}
	}
	return m
}

// Canonical devuelve los bytes de JCS(política): lo que se resume tras la etiqueta. nil si
// el File no salió de Parse.
func (f *File) Canonical() []byte {
	return append([]byte(nil), f.canonical...)
}

// Fingerprint devuelve la huella de la política, 64 hexadecimales en minúsculas, o "" si el
// File no salió de Parse (no hay árbol validado del que sacarla).
func (f *File) Fingerprint() string {
	if f.canonical == nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(EtiquetaHuella))
	h.Write(f.canonical)
	return hex.EncodeToString(h.Sum(nil))
}

// Fingerprint lee y valida un documento de política y devuelve su huella. Una política
// inválida no tiene huella: devuelve el error de Parse.
func Fingerprint(raw []byte) (string, error) {
	f, err := Parse(raw)
	if err != nil {
		return "", err
	}
	return f.Fingerprint(), nil
}

// NormalizeFingerprint normaliza una huella tecleada (§3.4): quita los seis separadores,
// pasa A–F a minúsculas y exige exactamente 64 de [0-9a-f]. Cualquier otra cosa es
// ErrHuella.
func NormalizeFingerprint(s string) (string, error) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case separadoresDeHuella[r]:
		case r >= 'A' && r <= 'F':
			b.WriteRune(r - 'A' + 'a')
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'):
			b.WriteRune(r)
		default:
			return "", fmt.Errorf("%w: %q no es una cifra hexadecimal ni un separador", ErrHuella, r)
		}
	}
	if b.Len() != 64 {
		return "", fmt.Errorf("%w: tiene %d cifras hexadecimales y una huella tiene 64", ErrHuella, b.Len())
	}
	if b.String() == HuellaDeEtiquetaSola {
		return "", fmt.Errorf("%w: %s", ErrHuella, "es la huella de una política vacía —el SHA-256 de la etiqueta sola—, que nunca es la de una política: el cálculo que la dio falló sin decirlo (la JCS no salió). Vuelve a calcularla con una política válida")
	}
	return b.String(), nil
}

// Grouped escribe una huella para personas: ocho grupos de ocho separados por un espacio.
// Es solo presentación; el valor es el de 64 cifras seguidas.
func Grouped(h string) string {
	if len(h) != 64 {
		return h
	}
	g := make([]string, 0, 8)
	for i := 0; i < 64; i += 8 {
		g = append(g, h[i:i+8])
	}
	return strings.Join(g, " ")
}
