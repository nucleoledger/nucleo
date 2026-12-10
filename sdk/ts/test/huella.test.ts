import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import {
  groupFingerprint,
  normalizeFingerprint,
  parsePolicyText,
  policyCanonical,
  policyFingerprint,
  PolicyError,
  POLICY_FINGERPRINT_MISMATCH,
  verifyReceipt,
  type Policy,
} from "../src/index.js";
import { readJSON } from "./vectors.js";

// La huella de la política (ADR-036, PROTOCOL 0.10-draft §3.4). Lo esperado se LEE de
// testdata/vectors/policy-fingerprint/, que calcula generar.py con una JCS independiente y
// hashlib: nada se recalcula con el código bajo prueba. Por la biblioteca Y por el bundle que
// carga la página.

interface CasoHuella {
  name: string;
  text: string;
  valid: boolean;
  jcs?: string;
  fingerprint: string | null;
  reason?: string;
}

interface CasoNormalizacion {
  name: string;
  input: string;
  valid: boolean;
  normalized: string | null;
}

const huellas = readJSON<{ requires: string; cases: CasoHuella[] }>("policy-fingerprint", "fingerprint.json");
const normalizacion = readJSON<{ cases: CasoNormalizacion[] }>("policy-fingerprint", "normalizacion.json");

const here = dirname(fileURLToPath(import.meta.url));
const bundlePath = join(here, "..", "..", "..", "web", "verify", "nucleo-verify.js");

function loadBundle(): Record<string, unknown> {
  const sandbox: Record<string, unknown> = { crypto: globalThis.crypto, console, TextEncoder, TextDecoder, atob, btoa };
  sandbox["globalThis"] = sandbox;
  runInNewContext(readFileSync(bundlePath, "utf8"), sandbox, { filename: "nucleo-verify.js" });
  return sandbox["NucleoVerify"] as Record<string, unknown>;
}

type Api = {
  policyFingerprint: (t: string) => Promise<string>;
  normalizeFingerprint: (s: string) => string;
};

const apis: Array<[string, Api]> = [
  ["biblioteca", { policyFingerprint, normalizeFingerprint }],
  ["bundle", loadBundle() as unknown as Api],
];

describe("los vectores de la huella", () => {
  it("son los de 0.10-draft, 51 casos", () => {
    expect(huellas.requires).toBe("0.10-draft");
    expect(huellas.cases.length).toBe(51);
    expect(normalizacion.cases.length).toBe(27);
  });

  for (const [quien, api] of apis) {
    for (const c of huellas.cases) {
      it(`${quien}: ${c.name}`, async () => {
        if (!c.valid) {
          // Una política inválida no tiene huella: el error de la política, con su motivo.
          let err: unknown;
          try {
            await api.policyFingerprint(c.text);
          } catch (e) {
            err = e;
          }
          expect(err, "una política inválida dio huella").toBeDefined();
          expect((err as { reason?: string }).reason).toBe(c.reason);
          return;
        }
        expect(await api.policyFingerprint(c.text)).toBe(c.fingerprint);
        if (quien === "biblioteca") expect(policyCanonical(parsePolicyText(c.text))).toBe(c.jcs);
      });
    }
    for (const c of normalizacion.cases) {
      it(`${quien}: normaliza ${c.name}`, () => {
        if (!c.valid) {
          expect(() => api.normalizeFingerprint(c.input)).toThrow(/huella mal formada/);
          return;
        }
        expect(api.normalizeFingerprint(c.input)).toBe(c.normalized);
      });
    }
  }

  it("una política inválida lanza PolicyError", async () => {
    const c = huellas.cases.find((x) => !x.valid)!;
    await expect(policyFingerprint(c.text)).rejects.toBeInstanceOf(PolicyError);
  });

  it("groupFingerprint da los ocho grupos de ADR-036", () => {
    expect(groupFingerprint("9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a")).toBe(
      "9c2dbd81 5a5c2a1a efbd5d22 db3f81c9 282e7d0d de32c90c 664ea4b2 c5a4463a",
    );
  });
});

// La política de valido-1-cosignature y su huella, calculada FUERA del código: la receta de
// ADR-036 (python3 con la JCS independiente y sha256sum) sobre ese documento.
interface VectorRecibo {
  receipt: string;
  policy: { origin: string; log_key: string; signer_key: string; witnesses: Record<string, string>; quorum: number };
}
const bueno = readJSON<VectorRecibo>("receipt", "valido-1-cosignature.json");
const malo = readJSON<VectorRecibo>("receipt", "invalido-cosignature-duplicada.json");
const HUELLA_BUENA = "78f7432a5e649461bfbd22295d63d36a9d71e0289560addd3fb80f0271a40528";

function politica(v: VectorRecibo): Policy {
  return {
    origin: v.policy.origin,
    logKey: v.policy.log_key,
    signerKey: v.policy.signer_key,
    witnesses: v.policy.witnesses,
    quorum: v.policy.quorum,
  };
}

describe("verifyReceipt y la huella esperada (ADR-036, aceptación 2)", () => {
  const texto = JSON.stringify(politica(bueno));
  const NBSP = String.fromCharCode(0xa0);

  it("policyFingerprint va en el resultado, de un objeto y de un texto leído", async () => {
    const r1 = await verifyReceipt(bueno.receipt, politica(bueno));
    expect(r1.valid).toBe(true);
    expect(r1.policyFingerprint).toBe(HUELLA_BUENA);
    const r2 = await verifyReceipt(bueno.receipt, parsePolicyText(texto));
    expect(r2.policyFingerprint).toBe(HUELLA_BUENA);
  });

  it("con la huella esperada, escrita como se copia de un PDF, vale", async () => {
    const tecleada = HUELLA_BUENA.slice(0, 32).toUpperCase() + "\n" + HUELLA_BUENA.slice(32, 40) + NBSP + HUELLA_BUENA.slice(40);
    const r = await verifyReceipt(bueno.receipt, politica(bueno), { expectedPolicyFingerprint: tecleada });
    expect(r.valid, r.reasons.join(" | ")).toBe(true);
  });

  it("con otra huella no vale, con policy_fingerprint_mismatch", async () => {
    const r = await verifyReceipt(bueno.receipt, politica(bueno), { expectedPolicyFingerprint: "0".repeat(64) });
    expect(r.valid).toBe(false);
    expect(r.reasons).toEqual([POLICY_FINGERPRINT_MISMATCH]);
    expect(POLICY_FINGERPRINT_MISMATCH).toBe("policy_fingerprint_mismatch");
    expect(r.policyFingerprint).toBe(HUELLA_BUENA);
    expect(r.blockIndex).toBeNull();
  });

  it("un recibo que tampoco verifica da los dos motivos", async () => {
    const r = await verifyReceipt(malo.receipt, politica(malo), { expectedPolicyFingerprint: "0".repeat(64) });
    expect(r.valid).toBe(false);
    expect(r.reasons[0]).toBe(POLICY_FINGERPRINT_MISMATCH);
    expect(r.reasons.length).toBe(2);
  });

  it("una huella esperada mal formada no vale, sin lanzar", async () => {
    for (const mal of ["1234", HUELLA_BUENA.slice(0, 16), "0x" + HUELLA_BUENA.slice(2), HUELLA_BUENA.slice(0, 32) + "-" + HUELLA_BUENA.slice(32)]) {
      const r = await verifyReceipt(bueno.receipt, politica(bueno), { expectedPolicyFingerprint: mal });
      expect(r.valid).toBe(false);
      expect(r.reasons[0]).toContain("no es una huella");
      expect(r.reasons).not.toContain(POLICY_FINGERPRINT_MISMATCH);
    }
  });

  it("con una política inválida, policyFingerprint es null", async () => {
    const r = await verifyReceipt(bueno.receipt, { ...politica(bueno), quorum: 0 });
    expect(r.valid).toBe(false);
    expect(r.policyFingerprint).toBeNull();
  });
});

// Una sola política por verificación (enmienda de ADR-036 del 2026-12-09). La huella que se
// informa es la de la política con la que se verificó: ni la de un objeto que alguien cambió
// después de leerlo (variante A) ni la de uno que cambió mientras verifyReceipt esperaba
// (variante B). Las huellas de B y C, como la de A, calculadas FUERA del código: la receta de
// ADR-036 con python3 (json.dumps ordenado y compacto, que es la JCS de un documento ASCII) y
// hashlib.
const HUELLA_B = "157629073fa27f7b2a3441fbed5eff94b399a8ebddc31644d9bd0c86630d40e4";
const HUELLA_C = "4a820ac4ba89fc3e52598f9d2bd34ab1f807ebbd58e4f81b6f89b431195ae27a";
const CLAVE_OTRO = "11".repeat(32);

describe("la política leída es inmutable (variante A)", () => {
  const conRetiradas = huellas.cases.find((c) => c.valid && c.text.includes("retiredErasureKeys"))!;

  for (const [quien, api] of [
    ["biblioteca", { parsePolicyText }],
    ["bundle", loadBundle() as unknown as { parsePolicyText: (t: string) => Policy }],
  ] as const) {
    it(`${quien}: parsePolicyText congela el objeto, witnesses y retiredErasureKeys`, () => {
      const pol = api.parsePolicyText(conRetiradas.text);
      expect(Object.isFrozen(pol)).toBe(true);
      expect(Object.isFrozen(pol.witnesses)).toBe(true);
      expect(Object.isFrozen(pol.retiredErasureKeys)).toBe(true);
    });
  }

  it("asignar lanza TypeError y no cambia ni la política, ni la huella, ni el veredicto", async () => {
    const pol = parsePolicyText(JSON.stringify(politica(bueno)));
    const antes = await verifyReceipt(bueno.receipt, pol, { expectedPolicyFingerprint: HUELLA_BUENA });
    expect(antes.valid, antes.reasons.join(" | ")).toBe(true);
    const mutable = pol as unknown as { quorum: number; witnesses: Record<string, string>; origin: string };
    expect(() => {
      mutable.quorum = 0;
    }).toThrow(TypeError);
    expect(() => {
      mutable.witnesses = {};
    }).toThrow(TypeError);
    expect(() => {
      mutable.witnesses["otro.example"] = CLAVE_OTRO;
    }).toThrow(TypeError);
    expect(() => {
      delete mutable.witnesses["witness.example/w1"];
    }).toThrow(TypeError);
    expect(pol.quorum).toBe(1);
    expect(Object.keys(pol.witnesses)).toEqual(["witness.example/w1"]);
    expect(await huellaDeTexto(pol)).toBe(HUELLA_BUENA);
    const despues = await verifyReceipt(bueno.receipt, pol, { expectedPolicyFingerprint: HUELLA_BUENA });
    expect(despues).toEqual(antes);
  });

  it("una copia modificada y válida tiene SU huella: congelar no impide hacer políticas nuevas", async () => {
    const pol = parsePolicyText(JSON.stringify(politica(bueno)));
    const otra: Policy = { ...pol, witnesses: { ...pol.witnesses, "otro.example": CLAVE_OTRO }, quorum: 2 };
    const r = await verifyReceipt(bueno.receipt, otra);
    expect(r.policyFingerprint).toBe(HUELLA_C);
    expect(await huellaDeTexto(pol)).toBe(HUELLA_BUENA);
  });
});

/** huellaDeTexto: la huella que informa verifyReceipt para esta política, sin huella esperada. */
async function huellaDeTexto(p: Policy): Promise<string | null> {
  return (await verifyReceipt(bueno.receipt, p)).policyFingerprint;
}

describe("verifyReceipt verifica y da la huella de una sola instantánea (variante B)", () => {
  // Una configuración compartida que se recarga en un servidor mientras una verificación
  // espera: la reproducción del hallazgo, con B = A con otro testigo y quorum 1.
  function cambiaABEnCurso(compartida: { witnesses: Record<string, string>; quorum: number }): void {
    compartida.witnesses = { "otro.example": CLAVE_OTRO };
    compartida.quorum = 1;
  }

  it("B de verdad no verifica el recibo: lo cosignó w1, que no está en B", async () => {
    const b: Policy = { ...politica(bueno), witnesses: { "otro.example": CLAVE_OTRO }, quorum: 1 };
    const r = await verifyReceipt(bueno.receipt, b);
    expect(r.valid).toBe(false);
    expect(r.policyFingerprint).toBe(HUELLA_B);
  });

  it("cambiar el objeto mientras espera no hace pasar el recibo con la huella de B", async () => {
    const compartida = { ...politica(bueno) };
    const prom = verifyReceipt(bueno.receipt, compartida, { expectedPolicyFingerprint: HUELLA_B });
    cambiaABEnCurso(compartida);
    const r = await prom;
    expect(r.policyFingerprint).toBe(HUELLA_BUENA);
    expect(r.valid).toBe(false);
    expect(r.reasons[0]).toBe(POLICY_FINGERPRINT_MISMATCH);
  });

  it("sin huella esperada, vale con los testigos de A y da la huella de A", async () => {
    const compartida = { ...politica(bueno) };
    const prom = verifyReceipt(bueno.receipt, compartida);
    cambiaABEnCurso(compartida);
    const r = await prom;
    expect(r.valid, r.reasons.join(" | ")).toBe(true);
    expect(r.cosigners).toEqual(["witness.example/w1"]);
    expect(r.policyFingerprint).toBe(HUELLA_BUENA);
  });
});

describe("sin huella no hay «no coincide» (H7 de la revisión B del 2026-12-09)", () => {
  // Una política inválida no tiene huella: no se comparó nada, y puede ser la del contrato
  // con un miembro de una versión futura del protocolo. El recibo no vale por la política.
  const invalida: Policy = { ...politica(bueno), quorum: 0 };

  it("con una huella esperada bien formada, el motivo es la política, no policy_fingerprint_mismatch", async () => {
    for (const esperada of [HUELLA_BUENA, "0".repeat(64)]) {
      const r = await verifyReceipt(bueno.receipt, invalida, { expectedPolicyFingerprint: esperada });
      expect(r.valid).toBe(false);
      expect(r.policyFingerprint).toBeNull();
      expect(r.reasons).not.toContain(POLICY_FINGERPRINT_MISMATCH);
      expect(r.reasons[0]).toContain("la política no se pudo leer");
    }
  });

  it("una huella esperada mal formada sigue siendo error de uso, aunque la política sea inválida", async () => {
    const r = await verifyReceipt(bueno.receipt, invalida, { expectedPolicyFingerprint: "1234" });
    expect(r.valid).toBe(false);
    expect(r.reasons[0]).toContain("no es una huella");
  });
});
