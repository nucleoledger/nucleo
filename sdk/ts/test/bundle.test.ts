import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { esperado, listVectors, motivoBase64, politicaDe, readJSON, veredictoTS, type Veredicto } from "./vectors.js";
import { LEGAL_NOTICE } from "../src/receipt.js";

// Verificación ANTI-TEATRO.
//
// La página web sirve un bundle de esta biblioteca. Si nadie lo prueba, nada
// impide que el fichero empaquetado se quede viejo, o que alguien lo edite a
// mano, y la página acabaría enseñando un ✔ producido por código que ninguna
// suite mira. Este test carga EXACTAMENTE el fichero que carga el HTML y le
// pasa los mismos vectores golden.

const here = dirname(fileURLToPath(import.meta.url));
const bundlePath = join(here, "..", "..", "..", "web", "verify", "nucleo-verify.js");
const htmlPath = join(here, "..", "..", "..", "web", "verify", "index.html");
const ejemploPath = join(here, "..", "..", "..", "web", "verify", "ejemplo.js");

interface Vector {
  name: string;
  receipt: string;
  policy: { origin: string; log_key: string;
  signer_key: string; witnesses: Record<string, string>; quorum: number; log_mldsa_key?: string };
  valid: boolean;
  reason?: string;
  provable_time?: string;
  block_index: number;
  requires?: string;
  verdicts?: { ts: Veredicto; php: Veredicto; go: Veredicto; without_log_mldsa_key: Veredicto };
}

/** loadBundle evalúa el bundle en un contexto limpio, como haría el navegador. */
function loadBundle(): Record<string, unknown> {
  const code = readFileSync(bundlePath, "utf8");
  const sandbox: Record<string, unknown> = { crypto: globalThis.crypto, console, TextEncoder, TextDecoder, atob, btoa };
  sandbox["globalThis"] = sandbox;
  runInNewContext(code, sandbox, { filename: "nucleo-verify.js" });
  const api = sandbox["NucleoVerify"];
  if (!api) throw new Error("el bundle no expone NucleoVerify");
  return api as Record<string, unknown>;
}

describe("el bundle que sirve la página web", () => {
  it("existe y expone verifyReceipt", () => {
    const api = loadBundle();
    expect(typeof api["verifyReceipt"]).toBe("function");
  });

  it("el HTML carga ese mismo fichero, y ninguna otra copia", () => {
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain('<script src="nucleo-verify.js">');
    // La página no debe traer su propia criptografía. Se buscan LLAMADAS, no
    // la palabra: el pie menciona Ed25519 para decir qué navegadores hacen
    // falta, y eso es prosa. Un test que confunda mencionar con implementar
    // obliga a reescribir el texto para que pase, que es exactamente al revés.
    for (const señal of ["crypto.subtle", "importKey(", "digest(", "function sha256"]) {
      expect(html, `el HTML parece implementar criptografía: ${señal}`).not.toContain(señal);
    }
  });

  it("el ejemplo embebido se carga ANTES del script que lo usa", () => {
    const html = readFileSync(htmlPath, "utf8");
    const ejemplo = html.indexOf('src="ejemplo.js"');
    const usa = html.indexOf("window.NUCLEO_EJEMPLO");
    expect(ejemplo).toBeGreaterThan(-1);
    expect(usa).toBeGreaterThan(ejemplo);
  });

  for (const file of listVectors("receipt")) {
    const v = readJSON<Vector>("receipt", file);
    it(`${v.name}: el bundle da el mismo veredicto que la biblioteca`, async () => {
      const api = loadBundle();
      const verify = api["verifyReceipt"] as (r: string, p: unknown) => Promise<{
        valid: boolean; provableTime: string | null; blockIndex: bigint | null; logMLDSA: string | null;
        reasons: string[] }>;
      const result = await verify(v.receipt, politicaDe(v));
      expect(result.valid).toBe(esperado(v));
      // Los de base64 (Sprint 38b): la página los rechaza por el mismo motivo que Go y PHP.
      if (v.name.startsWith("invalido-b64-")) expect(motivoBase64(result.reasons), result.reasons.join(" | ")).toBe(v.reason);
      expect(result.logMLDSA).not.toBe("verified");
      if (esperado(v)) {
        expect(result.provableTime).toBe(v.provable_time ?? null);
        expect(result.blockIndex).toBe(BigInt(v.block_index));
        const w = veredictoTS(v);
        if (w.log_mldsa !== undefined) expect(result.logMLDSA).toBe(w.log_mldsa);
      }
    });
  }

  // El exploit del recibo de ADR-017 contra el fichero que carga la página: se rechaza por
  // signerKey, y con la clave del header la misma prueba verifica (no cae por otra vía).
  it("el bundle rechaza por signerKey el recibo de un bloque de clave ajena (ADR-017)", async () => {
    const v = readJSON<Vector>("receipt", "invalido-bloque-de-clave-ajena.json");
    const api = loadBundle();
    const verify = api["verifyReceipt"] as (r: string, p: unknown) => Promise<{ valid: boolean; reasons: string[] }>;
    const pol = {
      origin: v.policy.origin,
      logKey: v.policy.log_key,
      signerKey: v.policy.signer_key,
      witnesses: v.policy.witnesses,
      quorum: v.policy.quorum,
    };
    const r = await verify(v.receipt, pol);
    expect(r.valid).toBe(false);
    expect(r.reasons).toContain("el bloque no está firmado por la clave del emisor que fija la política (signerKey)");
    const ajena = /"signer_pubkey":"([0-9a-f]{64})"/.exec(v.receipt)?.[1];
    expect(ajena).toBeDefined();
    const conAjena = await verify(v.receipt, { ...pol, signerKey: ajena });
    expect(conAjena.valid, `razones: ${conAjena.reasons.join(" | ")}`).toBe(true);
  });

  // La tercera implementación del rechazo: la que de verdad va a usar la contraparte
  // es el BUNDLE, no la biblioteca. Que la biblioteca rechace un recibo redirigido no
  // prueba que la página lo rechace: podría servir un bundle viejo. Este test va
  // contra el mismo fichero que carga el HTML.
  it("el bundle rechaza un recibo con el destinatario retocado", async () => {
    const v = readJSON<Vector>("receipt", "valido-1-cosignature.json");
    const api = loadBundle();
    const verify = api["verifyReceipt"] as (
      r: string,
      p: unknown,
    ) => Promise<{ valid: boolean; receiptSignatureVerified: boolean | null; reasons: string[] }>;
    const pol = {
      origin: v.policy.origin,
      logKey: v.policy.log_key,
        signerKey: v.policy.signer_key,
      witnesses: v.policy.witnesses,
      quorum: v.policy.quorum,
    };

    const bueno = await verify(v.receipt, pol);
    expect(bueno.valid, bueno.reasons.join(" | ")).toBe(true);
    expect(bueno.receiptSignatureVerified).toBe(true);

    const original = "María Pérez (cédula 1712345678)";
    const redirigido = v.receipt.replace(original, "Juan Gómez".padEnd(original.length));
    expect(redirigido).not.toBe(v.receipt);
    const malo = await verify(redirigido, pol);
    expect(malo.valid).toBe(false);
    expect(malo.receiptSignatureVerified).toBe(false);
  });

  {
  }

  it("el recibo de ejemplo de la página verifica con su política", async () => {
    const api = loadBundle();
    const sandbox: Record<string, unknown> = { window: {} };
    sandbox["globalThis"] = sandbox;
    runInNewContext(readFileSync(ejemploPath, "utf8"), sandbox, { filename: "ejemplo.js" });
    const ej = (sandbox["window"] as Record<string, unknown>)["NUCLEO_EJEMPLO"] as {
      receipt: string;
      policy: unknown;
    };
    const verify = api["verifyReceipt"] as (r: string, p: unknown) => Promise<{ valid: boolean }>;
    const result = await verify(ej.receipt, ej.policy);
    expect(result.valid, "el ejemplo que ofrece la página debe verificar").toBe(true);
  });
});

// La advertencia legal tiene dos copias por necesidad: una viaja dentro del
// recibo (y la cubre la igualdad byte a byte de Parse), y otra la pinta la
// página para quien mira el veredicto sin leer el texto. Dos copias divergen
// solas; esto es lo que lo impide.
describe("la advertencia legal", () => {
  const html = readFileSync(htmlPath, "utf8");

  /** aplana deja una sola línea con espacios simples, para comparar redacciones. */
  const aplana = (x: string) => x.replace(/\s+/g, " ").trim();

  it("la página la enseña, con la MISMA redacción que el recibo", () => {
    // El título y la prosa se comparan por separado porque en el HTML los separa
    // un <strong>. La prosa sí tiene que aparecer entera y seguida: es la parte
    // que dice qué NO es este documento, y basta con partirla para suavizarla.
    const [titulo, ...prosa] = LEGAL_NOTICE;
    expect(aplana(html)).toContain(titulo);
    expect(aplana(html)).toContain(aplana(prosa.join(" ")));
  });

  it("no es letra pequeña: tiene su propio estilo, no el de las notas", () => {
    // Si alguien la degradara a .nota acabaría en gris al pie de la tarjeta,
    // que es exactamente donde nadie la lee.
    expect(html).toMatch(/class="legal"/);
    expect(html).toMatch(/\.legal\s*\{/);
  });

  it("se enseña también cuando el veredicto es válido", () => {
    // El caso peligroso no es el rechazo: es el ✔ que alguien imprime y presenta.
    const tarjeta = html.slice(html.indexOf("Recibo válido"));
    expect(tarjeta).toContain("AVISO_LEGAL");
  });
});

// D.5 del Sprint 7d: con valid=false NINGUNA fila del dictamen muestra un ✔ sin
// calificar. La segunda auditoría adversarial enseñó, bajo "✘ Recibo NO válido",
// tres ✔: destinatario "(firmado por el emisor)", "firma del recibo ✔ verificada",
// "firma del bloque ✔ verificada". Eran verdades LOCALES —unos bytes cuadran con
// una clave— que no anclan nada si la cadena de atestación no verificó. Las filas
// viven en web/verify/dictamen.js, que es exactamente el fichero que carga la
// página, y este test las ejecuta sobre veredictos reales del bundle.
describe("el dictamen de la página", () => {
  const dictamenPath = join(here, "..", "..", "..", "web", "verify", "dictamen.js");
  const filasDe = (r: unknown): Array<[string, string]> => {
    const sandbox: Record<string, unknown> = {};
    sandbox["window"] = sandbox;
    runInNewContext(readFileSync(dictamenPath, "utf8"), sandbox, { filename: "dictamen.js" });
    return (sandbox["NUCLEO_DICTAMEN"] as (r: unknown) => Array<[string, string]>)(r);
  };
  const v = readJSON<Vector>("receipt", "valido-1-cosignature.json");
  const api = loadBundle();
  const verify = api["verifyReceipt"] as (r: string, p: unknown) => Promise<unknown>;
  const pol = {
    origin: v.policy.origin, logKey: v.policy.log_key, signerKey: v.policy.signer_key,
    witnesses: v.policy.witnesses, quorum: v.policy.quorum,
  };

  it("la página carga dictamen.js y lo usa", () => {
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain('src="dictamen.js"');
    expect(html).toContain("window.NUCLEO_DICTAMEN(r)");
  });

  it("con el recibo válido, las firmas y el destinatario llevan ✔ y la etiqueta", async () => {
    const filas = filasDe(await verify(v.receipt, pol));
    const f = Object.fromEntries(filas);
    expect(f["destinatario"]).toContain("(firmado por el emisor)");
    expect(f["firma del recibo"]).toMatch(/^✔/);
    expect(f["firma del bloque"]).toMatch(/^✔/);
  });

  for (const [nombre, rota] of Object.entries({
    "clave del log equivocada": { ...pol, logKey: "22".repeat(32) },
    "clave de testigo equivocada": { ...pol, witnesses: { [Object.keys(pol.witnesses)[0]!]: "11".repeat(32) } },
    // Quórum 2 con un solo testigo es una política INVÁLIDA desde ADR-018; el caso
    // que se quiere es un quórum válido que el recibo no alcanza.
    "quórum no alcanzado": { ...pol, witnesses: { ...pol.witnesses, "otro.example/w9": "cd".repeat(32) }, quorum: 2 },
  })) {
    it(`${nombre}: ninguna fila muestra ✔ sin calificar`, async () => {
      const r = (await verify(v.receipt, rota)) as { valid: boolean; receiptSignatureVerified: boolean | null };
      expect(r.valid).toBe(false);
      // Las firmas locales SÍ cuadran en este caso: es justo lo que hay que calificar.
      expect(r.receiptSignatureVerified).toBe(true);
      const filas = filasDe(r);
      for (const [k, texto] of filas) {
        expect(texto.startsWith("✔"), `fila ${k}: ${texto}`).toBe(false);
        expect(texto, `fila ${k}`).not.toContain("(firmado por el emisor)");
      }
      const f = Object.fromEntries(filas);
      expect(f["firma del recibo"]).toContain("no ancla nada");
      expect(f["destinatario"]).toContain("NO VERIFICADO");
    });
  }

  it("la firma ML-DSA del log tiene su fila y no aparece entre las ignoradas", async () => {
    const m = readJSON<Vector>("receipt", "valido-firma-mldsa-del-log.json");
    const r = await verify(m.receipt, {
      origin: m.policy.origin, logKey: m.policy.log_key, signerKey: m.policy.signer_key,
      witnesses: m.policy.witnesses, quorum: m.policy.quorum,
    });
    const f = Object.fromEntries(filasDe(r));
    expect(f["firma post-cuántica del log"]).toContain("ML-DSA-44");
    expect(f["firma post-cuántica del log"]).toContain("tu política no fija su clave (logMLDSAKey)");
    expect(f["firmas ignoradas"]).toBeUndefined();
  });

  // Sprint 32 (ADR-034 §D, opción B): los siete recibos 0.8-draft por el bundle y el
  // dictamen de la página, con la política del vector —logMLDSAKey incluida—.
  // "present-unverified" no puede parecer una comprobación superada.
  const NO_VERIFICADA =
    "⚠ firma post-cuántica presente, NO verificada: este verificador no implementa ML-DSA-44; para verificarla, `nucleo verify-receipt`";
  const de08 = listVectors("receipt")
    .map((f) => readJSON<Vector>("receipt", f))
    .filter((x) => x.requires === "0.8-draft");

  it("son los siete recibos 0.8-draft", () => {
    expect(de08).toHaveLength(7);
  });

  for (const x of de08) {
    it(`${x.name}: la página da el veredicto "ts" y nunca una ML-DSA verificada`, async () => {
      const r = (await verify(x.receipt, politicaDe(x))) as {
        valid: boolean; logMLDSA: string | null; logMLDSANote: string | null; reasons: string[] };
      const w = veredictoTS(x);
      expect(r.valid, r.reasons.join(" | ")).toBe(w.valid);
      const filas = filasDe(r);
      const f = Object.fromEntries(filas);
      for (const [k, texto] of filas) {
        expect(texto.toLowerCase(), `fila ${k}`).not.toContain("ml-dsa-44 verificada");
      }
      if (w.valid) {
        expect(r.logMLDSA).toBe("present-unverified");
        expect(f["firma post-cuántica del log"]!.startsWith(NO_VERIFICADA), f["firma post-cuántica del log"]).toBe(true);
        expect(f["firma post-cuántica del log"]).not.toMatch(/^[✔◐]/);
      } else {
        expect(f["firma post-cuántica del log"]).toBeUndefined();
        expect(r.reasons.join(" | ")).toMatch(/ML-DSA-44/);
      }
    });
  }

  it("ausente: un recibo sin línea ML-DSA y una política sin la clave", async () => {
    const f = Object.fromEntries(filasDe(await verify(v.receipt, pol)));
    expect(f["firma post-cuántica del log"]).toMatch(/^ausente: /);
  });

  it("la página explica los tres estados", () => {
    const html = readFileSync(htmlPath, "utf8");
    for (const t of ["Presente, NO verificada", "Ausente", "✘ Recibo NO válido", "<code>nucleo verify-receipt</code>"]) {
      expect(html).toContain(t);
    }
  });

  it("el literal de la etiqueta aparece una sola vez, y en dictamen.js", () => {
    const dictamen = readFileSync(dictamenPath, "utf8");
    const html = readFileSync(htmlPath, "utf8");
    expect(dictamen.split('"  (firmado por el emisor)"').length - 1).toBe(1);
    expect(html.split('"  (firmado por el emisor)"').length - 1).toBe(0);
  });
});

// La huella de la política en la página (ADR-036, aceptación 2): junto al veredicto, también
// si el recibo no vale; el campo «huella esperada», que se rellena desde #huella=; «coincide»
// / «NO coincide»; y el límite escrito. La lógica vive en dictamen.js y se ejecuta aquí sobre
// veredictos reales del bundle.
describe("la huella de la política en la página", () => {
  const dictamenPath = join(here, "..", "..", "..", "web", "verify", "dictamen.js");
  const sandbox: Record<string, unknown> = {};
  sandbox["window"] = sandbox;
  runInNewContext(readFileSync(dictamenPath, "utf8"), sandbox, { filename: "dictamen.js" });
  type Huella = { estado: string; clase: string; titulo: string; detalle: string } | null;
  const huellaDe = sandbox["NUCLEO_HUELLA"] as (r: unknown, esperada: string) => Huella;
  const motivo = sandbox["NUCLEO_MOTIVO"] as (x: string) => string;
  const api = loadBundle();
  const verify = api["verifyReceipt"] as (r: string, p: unknown, o?: unknown) => Promise<{ valid: boolean; policyFingerprint: string | null; reasons: string[] }>;
  const v = readJSON<Vector>("receipt", "valido-1-cosignature.json");
  const pol = {
    origin: v.policy.origin, logKey: v.policy.log_key, signerKey: v.policy.signer_key,
    witnesses: v.policy.witnesses, quorum: v.policy.quorum,
  };
  // Calculada fuera del código con la receta de ADR-036 (python3 y sha256sum).
  const H = "78f7432a5e649461bfbd22295d63d36a9d71e0289560addd3fb80f0271a40528";
  const AGRUPADA = "78f7432a 5e649461 bfbd2229 5d63d36a 9d71e028 9560addd 3fb80f02 71a40528";

  it("la página tiene el campo, lo rellena desde #huella= y no guarda nada", () => {
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain('id="huella-esperada"');
    expect(html).toContain("huella=([^&]*)/.exec(location.hash)");
    expect(html).toContain("window.NUCLEO_HUELLA(r, esperada)");
    expect(html).toContain("window.NUCLEO_MOTIVO(x)");
    expect(html).toContain("expectedPolicyFingerprint: esperada");
    expect(html).toContain("NucleoVerify.normalizeFingerprint(huellaEsperada.value)");
    expect(html).not.toContain("localStorage");
    expect(html).not.toContain("sessionStorage");
  });

  it("el límite está escrito: una página manipulada puede mentir", () => {
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("una página manipulada puede decir «coincide» sin que sea cierto");
    expect(html).toContain("nucleo verify-receipt --expect-fingerprint");
  });

  it("sin huella esperada, la enseña agrupada para compararla con el contrato", async () => {
    const r = await verify(v.receipt, pol);
    expect(r.policyFingerprint).toBe(H);
    const h = huellaDe(r, "")!;
    expect(h.estado).toBe("sin-esperada");
    expect(h.titulo).toBe("Verificado con la política de huella " + AGRUPADA);
    expect(h.detalle).toContain("contrato");
  });

  it("con la huella esperada igual, «coincide»", async () => {
    const r = await verify(v.receipt, pol, { expectedPolicyFingerprint: H });
    expect(r.valid).toBe(true);
    const h = huellaDe(r, H)!;
    expect(h.estado).toBe("coincide");
    expect(h.titulo).toContain("coincide con la esperada");
  });

  it("con otra, «NO coincide», el recibo no vale y el motivo se lee como frase", async () => {
    const otra = "0".repeat(64);
    const r = await verify(v.receipt, pol, { expectedPolicyFingerprint: otra });
    expect(r.valid).toBe(false);
    const h = huellaDe(r, otra)!;
    expect(h.estado).toBe("no-coincide");
    expect(h.titulo).toContain("NO coincide");
    expect(h.detalle).toContain(AGRUPADA);
    expect(r.reasons[0]).toBe("policy_fingerprint_mismatch");
    expect(motivo(r.reasons[0]!)).toBe("La política no es la de tu contrato: su huella no es la esperada.");
    expect(motivo("otra cosa")).toBe("otra cosa");
  });

  it("también con un recibo que no vale, y sin bloque si la política no es válida", async () => {
    const rota = await verify(v.receipt, { ...pol, logKey: "22".repeat(32) });
    expect(rota.valid).toBe(false);
    expect(huellaDe(rota, "")!.titulo).toMatch(/^Comprobado con la política de huella /);
    const invalida = await verify(v.receipt, { ...pol, quorum: 0 });
    expect(huellaDe(invalida, "")).toBeNull();
  });

  // Sprint 47b: la huella se pinta grupo a grupo, y ningún grupo se parte en dos líneas.
  const pinta = sandbox["NUCLEO_HUELLA_HTML"] as (h: Huella, conLimite: boolean) => string;
  /** fueraDeGrupo: las tiradas de cifras hexadecimales que NO están solas dentro de un grupo. */
  const fueraDeGrupo = (html: string): string[] =>
    (html.replace(/<(span|mark) class="grupo(?: distinto)?">[0-9a-f]{8}<\/(span|mark)>/g, "")
      .match(/[0-9a-f]{8,}/g) ?? []);

  it("en los tres estados, cada grupo de 8 cifras va en su pieza que no se parte", async () => {
    const otra = "0".repeat(64);
    const casos: Array<[string, Huella]> = [
      ["sin-esperada", huellaDe(await verify(v.receipt, pol), "")],
      ["coincide", huellaDe(await verify(v.receipt, pol, { expectedPolicyFingerprint: H }), H)],
      ["no-coincide", huellaDe(await verify(v.receipt, pol, { expectedPolicyFingerprint: otra }), otra)],
    ];
    for (const [estado, h] of casos) {
      const html = pinta(h, estado !== "sin-esperada");
      expect(html).toContain(`data-estado="${estado}"`);
      for (const g of AGRUPADA.split(" ")) expect(html).toMatch(new RegExp(`class="grupo(?: distinto)?">${g}<`));
      expect(fueraDeGrupo(html), estado).toEqual([]);
    }
    const css = readFileSync(htmlPath, "utf8");
    expect(css).toContain(".huella .grupo { white-space: nowrap; }");
    // Las reglas de la huella no parten palabras.
    expect(css.split("\n").filter((l) => l.includes(".huella") && l.includes("break-"))).toEqual([]);
    expect(css).toContain("window.NUCLEO_HUELLA_HTML(hu, !!esperada)");
  });

  it("«NO coincide»: las dos huellas alineadas en monoespaciada, y el primer grupo distinto dicho con palabras", async () => {
    // Igual que H en los dos primeros grupos; distinta desde el tercero.
    const otra = H.slice(0, 16) + "f".repeat(48);
    const r = await verify(v.receipt, pol, { expectedPolicyFingerprint: otra });
    const h = huellaDe(r, otra)!;
    expect(h.estado).toBe("no-coincide");
    const html = pinta(h, true);
    expect(html).toContain('<div class="huella-par"><span class="rotulo">esta política:</span>');
    expect(html).toContain('<span class="rotulo">esperada:</span>');
    // El resaltado cae en el tercer grupo de las DOS huellas, y en ningún otro.
    expect(html.match(/<mark class="grupo distinto">[0-9a-f]{8}<\/mark>/g)).toEqual([
      '<mark class="grupo distinto">bfbd2229</mark>',
      '<mark class="grupo distinto">ffffffff</mark>',
    ]);
    expect(html).toContain("Difieren desde el grupo 3 de 8 (resaltado); los anteriores son iguales.");
    expect(html).toContain("pide al emisor la que corresponde al anexo firmado");
    expect(html).toContain("Una página manipulada puede decir «coincide»");
    // Distinta ya en el primero.
    const cero = "0".repeat(64);
    const h0 = huellaDe(await verify(v.receipt, pol, { expectedPolicyFingerprint: cero }), cero)!;
    expect(pinta(h0, true)).toContain("Difieren desde el grupo 1 de 8 (resaltado): ya el primero es distinto.");
    const css = readFileSync(htmlPath, "utf8");
    expect(css).toMatch(/\.huella \.huella-par \{[^}]*grid-template-columns: max-content 1fr/);
    expect(css).toContain(".huella .huella-mono, .huella .huella-par { font-family: ui-monospace");
  });

  it("a 390 px la tabla del recibo no parte palabras ni fechas (Sprint 48)", () => {
    const html = readFileSync(htmlPath, "utf8");
    // Sin break-all en ninguna parte: partía «(cédula 171 / 2345678)» y «nucleoledge / r.com».
    expect(html).not.toContain("break-all");
    // overflow-wrap: anywhere, y no break-word: es el único que cuenta para el ancho mínimo de
    // la columna de la rejilla, así que un hash sin espacios sigue cabiendo y el texto normal
    // solo se parte entre palabras.
    expect(html).toMatch(/\bdd \{[^}]*word-break: normal;[^}]*overflow-wrap: anywhere;[^}]*min-width: 0;/);
    expect(html).toMatch(/@media \(max-width: 560px\) \{[^}]*\bdl \{ grid-template-columns: 1fr; \}/);
    // Cada instante de los relojes, entero: «2026-09-06T14:32:00Z» no se parte en el guion.
    expect(html).toContain(".instante { white-space: nowrap; }");
    expect(html).toContain('<span class="instante">${escapa(r.declaredTime ?? "—")}</span>');
    expect(html).toContain('\'<span class="instante">\' + escapa(r.provableTime) + "</span>"');
  });

  it("«NO coincide»: sin tabla ni relojes, una sola línea; el veredicto sigue siendo NO válido", () => {
    expect(sandbox["NUCLEO_SIN_DATOS_NO_COINCIDE"]).toBe(
      "No se muestran los datos del recibo: verificarlo con una política que no es la de tu contrato no demuestra nada.");
    const html = readFileSync(htmlPath, "utf8");
    // La rama de «NO coincide» pinta veredicto, huella, la línea y el aviso legal, y sale antes
    // de la tabla (<dl>) y de los relojes.
    const i = html.indexOf('if (hu && hu.estado === "no-coincide") {');
    expect(i).toBeGreaterThan(0);
    const rama = html.slice(i, html.indexOf("return;", i));
    expect(rama).toContain("${veredicto}");
    expect(rama).toContain("window.NUCLEO_SIN_DATOS_NO_COINCIDE");
    expect(rama).toContain("${AVISO_LEGAL}");
    expect(rama).not.toContain("<dl>");
    expect(rama).not.toContain("relojes");
    expect(rama).not.toContain("razones");
    expect(html).toContain('${ok ? "✔ Recibo válido" : "✘ Recibo NO válido"}');
  });
});
