package main

import (
	"flag"

	"github.com/nucleoledger/nucleo/internal/policy"
)

// La huella de la política (ADR-036, PROTOCOL 0.10-draft §3.4): un valor de 64 cifras que el
// emisor y la contraparte comparan en vez del documento entero —en un anexo del contrato
// firmado con la firma electrónica del emisor—. Este fichero es la orden `policy` y lo que
// comparten las demás órdenes que la imprimen.

// motivoHuellaDistinta es el motivo de rechazo cuando la huella de la política no es la
// esperada. El mismo literal en la CLI, en TypeScript y en PHP (ADR-036, aceptación 2).
const motivoHuellaDistinta = "policy_fingerprint_mismatch"

func cmdPolicy(e *env, args []string) error {
	uso := "uso:\n" +
		"  nucleo policy fingerprint --policy-file POLITICA   la huella, para compararla con la del contrato\n" +
		"  nucleo policy canonical --policy-file POLITICA     la JCS que se resume (sin salto de línea)"
	if len(args) == 0 {
		return usageErr("%s", uso)
	}
	sub := args[0]
	if sub != "fingerprint" && sub != "canonical" {
		return usageErr("policy no conoce %q\n%s", sub, uso)
	}
	fs := flag.NewFlagSet("policy "+sub, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	politica := &optString{}
	fs.Var(politica, "policy-file", "fichero JSON con la política")
	if err := fs.Parse(args[1:]); err != nil {
		return usageErr("%v", err)
	}
	if fs.NArg() > 0 {
		return usageErr("policy %s no admite argumentos sueltos (%q): la política va en --policy-file", sub, fs.Arg(0))
	}
	if !politica.set || politica.v == "" {
		return usageErr("policy %s necesita --policy-file POLITICA", sub)
	}
	// Como verify-receipt: sin ledger, sin passphrase y sin red. Una política inválida es el
	// error de siempre (código 1): no tiene huella.
	f, err := loadPolicyFile(e, politica.v)
	if err != nil {
		return err
	}
	if sub == "canonical" {
		c := f.Canonical()
		e.out(map[string]any{"canonical": string(c)}, func() {
			// Los bytes tal cual, sin salto de línea: es lo que va detrás de la etiqueta en
			// la receta de ADR-036: c=$(nucleo policy canonical …) && printf '<etiqueta>\n%s'
			// "$c" | sha256sum. Con && y no con { printf; nucleo; } | sha256sum, que con una
			// política inválida resumía la etiqueta sola y salía con 0.
			_, _ = e.stdout.Write(c)
		})
		return nil
	}
	h := f.Fingerprint()
	e.out(map[string]any{"policy_fingerprint": h}, func() {
		e.printf("huella de la política: %s\n", policy.Grouped(h))
		e.printf("  Compárala con la del anexo de tu contrato, firmado por el emisor. Cualquier cambio de\n")
		e.printf("  la política la cambia, y la nueva se vuelve a confirmar por ese canal (ADR-036).\n")
	})
	return nil
}
