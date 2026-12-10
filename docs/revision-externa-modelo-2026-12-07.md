# Revisión adversarial de Núcleo — 2026-12-07

**Revisor:** OpenCode con GPT-6 Sol. **Base:** `main` de ese día, que era `ad8be5d` (Sprint 47b);
la sesión no dejó registrada la base, así que es la base deducida, no una anotada. **Alcance
pedido:** la huella de la política (ADR-036, PROTOCOL 0.10-draft §3.4) en Go, TypeScript, PHP y
la página. No se cambió código ni vectores.

## Resultado

**INCOMPLETA.** El proveedor cortó la sesión antes de que terminara, con el mensaje «flagged for
possible cybersecurity risk… apply for Daybreak access». No hubo informe final ni tabla de
intentos. Lo único que quedó es una **pista parcial**, sin reproducción: **los objetos de
política son mutables**.

Por ese corte, el Sprint 48, que cierra lo que la revisión apuntó, no se delegó a OpenCode.

### H1 — La huella informada podía no ser la de la política verificada (variante A) — confirmada por el arquitecto

**Regla/garantía:** ADR-036, decisión 4 de la aceptación (la huella sale de la JCS que guardó el
lector) y G68–G69. **Hallazgo:** en TypeScript, la `Policy` que devuelve `parsePolicyText` se
podía cambiar después de leerla. `policyFingerprint`/`huellaDe` seguían dando la huella del
documento, sacada de la JCS guardada en `JCS_DE_POLITICA`, y una `expectedPolicyFingerprint`
igual a esa huella seguía «coincidiendo», mientras `verifyReceipt` verificaba con el estado
cambiado (`validatePolicy` del objeto actual):

```js
pol = parsePolicyText(A); pol.quorum = 0; pol.witnesses = {};
```

El arquitecto confirmó la pista contra `44895d1` con `web/verify/nucleo-verify.js` en un `vm` de
Node. En PHP existía lo mismo: las propiedades de `Policy` eran públicas y escribibles, y una
`Policy` cambiada verificaba con lo cambiado (en el test en rojo del Sprint 48, sin `signerKey`)
mientras informaba la huella del documento.

### H2 — Un objeto compartido cambiado durante la verificación (variante B) — encontrada por el arquitecto

No es de la revisión: la encontró el arquitecto al preparar el Sprint 48, y congelar el objeto
no la arregla, porque el objeto es del llamante. Un objeto plano que una configuración
compartida recarga mientras `verifyReceipt` espera:

```js
const compartida = {...A};
const prom = verifyReceipt(recibo, compartida, { expectedPolicyFingerprint: fpB });
compartida.witnesses = {...testigos de B}; compartida.quorum = 1;
await prom  // → valid: true, policyFingerprint === fpB, cosigners ["witness.example/w1"]
```

`w1` no está en B, y con B de verdad el mismo recibo no vale («quórum de testigos no alcanzado:
0 de 1»). La causa: `verificar()` tomaba las claves al principio, pero volvía a leer
`policy.origin` después de cada `await`, y `conHuella` volvía a validar el objeto del llamante
al final de toda la verificación. Datos: `testdata/vectors/receipt/valido-1-cosignature.json`; B
es A con `witnesses {"otro.example": "11"×32}` y `quorum 1`.

## Lo que lo cierra

Ninguna de las dos variantes salió en una versión publicada: la huella está en `[Unreleased]`.

| Commit | Qué cierra |
|---|---|
| `39f254f` fix(sdk-ts): la política leída es inmutable | H1 en TypeScript: `Policy` congelada en profundidad antes de guardar su JCS; interfaz `readonly` |
| `439189e` fix(sdk-ts): verifyReceipt verifica y da la huella de una sola instantánea | H2: una instantánea síncrona al entrar; nada vuelve a leer el objeto del llamante |
| `f382189` fix(sdk-php): Policy inmutable, una sola conversión por verificación y mínimo PHP 8.1 | H1 en PHP: propiedades `readonly`; `Verifier::verify` convierte una vez |
| `d5c3b49` test(policy): la huella y la política de verificación salen del mismo File | Go, comprobado sin cambio de código: el test lo fija |

El requisito queda en la enmienda de ADR-036 del 2026-12-09, y la garantía en GARANTIAS G71, con
sus tests.
