import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createContext, runInContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { readJSON } from "./vectors.js";

// La INTERFAZ de la página, no solo su bundle (Sprint 49; H5 y H6 de las revisiones del
// 2026-12-09, que encontraron en el <script> de index.html lo que los tests del bundle no
// veían). Se ejecuta el <script> en línea de verdad, con el bundle, ejemplo.js y dictamen.js,
// sobre un DOM mínimo: los elementos por id, sus eventos y location.hash.

const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, "..", "..", "..", "web", "verify");
const html = readFileSync(join(web, "index.html"), "utf8");
const enLinea = html.slice(html.lastIndexOf("<script>") + "<script>".length, html.lastIndexOf("</script>"));

interface Elemento {
  value: string;
  innerHTML: string;
  disabled: boolean;
  classList: { add(): void; remove(): void };
  h: Record<string, (e?: unknown) => unknown>;
  addEventListener(t: string, f: (e?: unknown) => unknown): void;
}

function pagina(hash = "") {
  const els: Record<string, Elemento> = {};
  const el = (id: string): Elemento =>
    (els[id] ??= {
      value: "",
      innerHTML: "",
      disabled: false,
      classList: { add() {}, remove() {} },
      h: {},
      addEventListener(t, f) {
        this.h[t] = f;
      },
    });
  const deVentana: Record<string, () => void> = {};
  const ctx: Record<string, unknown> = {
    document: { getElementById: el },
    location: { hash },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    console,
    addEventListener: (t: string, f: () => void) => (deVentana[t] = f),
  };
  ctx["window"] = ctx;
  ctx["globalThis"] = ctx;
  createContext(ctx);
  for (const f of ["nucleo-verify.js", "ejemplo.js", "dictamen.js"]) runInContext(readFileSync(join(web, f), "utf8"), ctx);
  runInContext(enLinea, ctx);
  const loc = ctx["location"] as { hash: string };
  return {
    el,
    cambiaEnlace(h: string) {
      loc.hash = h;
      deVentana["hashchange"]!();
    },
    teclea(id: string, valor: string) {
      el(id).value = valor;
      el(id).h["input"]?.();
    },
    verificar: () => el("verificar").h["click"]!() as Promise<void>,
  };
}

const v = readJSON<{ receipt: string; policy: { origin: string; log_key: string; signer_key: string; witnesses: Record<string, string>; quorum: number } }>(
  "receipt",
  "valido-1-cosignature.json",
);
const POL = JSON.stringify({ origin: v.policy.origin, logKey: v.policy.log_key, signerKey: v.policy.signer_key, witnesses: v.policy.witnesses, quorum: v.policy.quorum });
const H = "78f7432a5e649461bfbd22295d63d36a9d71e0289560addd3fb80f0271a40528";
const OTRA = "0".repeat(64);
const NO_ES_HUELLA = "✘ La huella esperada no es una huella";

function conRecibo(hash = "") {
  const p = pagina(hash);
  p.el("recibo").value = v.receipt;
  p.el("politica").value = POL;
  return p;
}

describe("la página: un blanco raro no apaga la comparación (H5)", () => {
  for (const [nombre, blanco] of [
    ["U+2003", String.fromCharCode(0x2003)],
    ["U+3000", String.fromCharCode(0x3000)],
    ["BOM", String.fromCharCode(0xfeff)],
    ["VT", String.fromCharCode(0x0b)],
    ["U+2028", String.fromCharCode(0x2028)],
  ] as const) {
    it(`${nombre} como único contenido del campo es «no es una huella», no «sin huella esperada»`, async () => {
      const p = conRecibo();
      p.el("huella-esperada").value = blanco;
      await p.verificar();
      expect(p.el("salida").innerHTML).toContain(NO_ES_HUELLA);
      expect(p.el("salida").innerHTML).not.toContain("✔ Recibo válido");
    });
  }

  it("solo espacios también: tras quitarlos quedan 0 cifras, que es la verdad", async () => {
    const p = conRecibo();
    p.el("huella-esperada").value = "   ";
    await p.verificar();
    expect(p.el("salida").innerHTML).toContain(NO_ES_HUELLA);
    expect(p.el("salida").innerHTML).toContain("tiene 0 cifras");
  });

  it("el campo vacío sigue siendo «sin huella esperada»", async () => {
    const p = conRecibo();
    await p.verificar();
    expect(p.el("salida").innerHTML).toContain("✔ Recibo válido");
    expect(p.el("salida").innerHTML).toContain('data-estado="sin-esperada"');
  });
});

describe("la página: cambiar una entrada borra el veredicto (H6)", () => {
  it("cambiar el enlace después de verificar deja #salida vacía", async () => {
    const p = conRecibo("#huella=" + H);
    await p.verificar();
    expect(p.el("salida").innerHTML).toContain('data-estado="coincide"');
    p.cambiaEnlace("#huella=" + OTRA);
    expect(p.el("huella-esperada").value).toBe(OTRA);
    expect(p.el("salida").innerHTML).toBe("");
  });

  for (const id of ["recibo", "politica", "huella-esperada"]) {
    it(`teclear en ${id} después de verificar deja #salida vacía`, async () => {
      const p = conRecibo();
      await p.verificar();
      expect(p.el("salida").innerHTML).toContain("✔ Recibo válido");
      p.teclea(id, p.el(id).value + " ");
      expect(p.el("salida").innerHTML).toBe("");
    });
  }

  it("un enlace sin #huella= vacía el campo que había rellenado el enlace anterior", () => {
    const p = conRecibo("#huella=" + H);
    expect(p.el("huella-esperada").value).toBe(H);
    p.cambiaEnlace("");
    expect(p.el("huella-esperada").value).toBe("");
  });

  it("…pero no la que tecleó la persona", () => {
    const p = conRecibo("#huella=" + H);
    p.teclea("huella-esperada", OTRA);
    p.cambiaEnlace("#otra-cosa");
    expect(p.el("huella-esperada").value).toBe(OTRA);
  });

  it("un resultado que termina después de un cambio no se pinta", async () => {
    const p = conRecibo("#huella=" + H);
    const enCurso = p.verificar();
    p.teclea("politica", POL + " ");
    await enCurso;
    expect(p.el("salida").innerHTML).toBe("");
  });
});
