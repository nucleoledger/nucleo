> **Registro versionado (Sprint 49).** Revisión **A** del 2026-12-09: OpenCode con GPT-6 Sol. Esta vez el filtro del proveedor no la cortó (la del 2026-12-07 sí: `docs/revision-externa-modelo-2026-12-07.md`). El texto de abajo es el informe tal como se entregó; solo se añaden este encabezado y la sección «Cierre».
>
> **Nota del arquitecto.** Las dos sesiones de revisión del 2026-12-09 (A y B) usaron el mismo worktree (`~/nucleo-revision`, la ruta fija del prompt), y la A lo quitó antes de que la B terminara. Por eso el arquitecto volvió a verificar por su cuenta H1, H2, H3, H4, H7, H8 y N1 de la B, y H1 y H2 de la A (que son H5 y H6 de la B). La próxima vez, cada revisor tendrá su propia ruta.

# Revisión adversarial de ADR-036 — 2026-12-09

**Alcance:** revisión de solo lectura del commit `44895d109791ed124094874a4b3331e8a0a0ee27`, en el worktree separado `~/nucleo-revision`. Se leyeron ADR-036 (incluida su enmienda), PROTOCOL §3.4, GARANTIAS G68–G70, los lectores y verificadores Go/TS/PHP, las órdenes `policy`, `sync`, `reconcile`, `verify-receipt`, la página y el generador de vectores. El checkout principal del Sprint 48 no se usó para las pruebas. No se incluyen los tres defectos ya conocidos y asignados a ese sprint.

## Resultado

**Dos hallazgos confirmados en la interfaz de la página:** una huella esperada mal formada puede tratarse como si no se hubiese proporcionado; y un cambio de `#huella=` puede dejar visible un «coincide» calculado con la huella anterior. No encontré discrepancias de JCS o de los seis separadores en los caminos de biblioteca y bundle que pude ejecutar. PHP no estuvo disponible en este entorno; su comportamiento dinámico no se da por comprobado.

### Reproducción común de los dos hallazgos

Desde la raíz del worktree, este comando ejecuta el JavaScript real de la página y su bundle con un DOM mínimo, usando el recibo válido del repositorio; no escribe ficheros:

```bash
node -e 'const fs=require("node:fs"),vm=require("node:vm");global.crypto=require("node:crypto").webcrypto;const ids=["recibo","politica","salida","huella-esperada","verificar","ejemplo","limpiar"];const el=Object.fromEntries(ids.map(k=>[k,{value:"",innerHTML:"",on:{},classList:{add(){},remove(){}},addEventListener(t,f){this.on[t]=f}}]));global.document={getElementById:k=>el[k]};global.location={hash:""};global.window={on:{},addEventListener(t,f){this.on[t]=f}};for(const file of ["web/verify/nucleo-verify.js","web/verify/dictamen.js"])vm.runInThisContext(fs.readFileSync(file,"utf8"));vm.runInThisContext(fs.readFileSync("web/verify/index.html","utf8").match(/<script>\s*([\s\S]*?)<\/script>/)[1]);const v=JSON.parse(fs.readFileSync("testdata/vectors/receipt/valido-1-cosignature.json","utf8"));el.recibo.value=v.receipt;el.politica.value=JSON.stringify({origin:v.policy.origin,logKey:v.policy.log_key,signerKey:v.policy.signer_key,witnesses:v.policy.witnesses,quorum:v.policy.quorum});(async()=>{el["huella-esperada"].value="\u2003";await el.verificar.on.click();console.log("U+2003: válido="+el.salida.innerHTML.includes("✔ Recibo válido")+", error-uso="+el.salida.innerHTML.includes("La huella esperada no es una huella"));el["huella-esperada"].value="78f7432a5e649461bfbd22295d63d36a9d71e0289560addd3fb80f0271a40528";await el.verificar.on.click();location.hash="#huella="+"0".repeat(64);window.on.hashchange();console.log("hashchange: campo="+el["huella-esperada"].value.slice(0,8)+", recibo-válido="+el.salida.innerHTML.includes("✔ Recibo válido")+", dice-coincide="+el.salida.innerHTML.includes("✔ La huella de la política coincide"))})();'
```

Salida real:

```text
U+2003: válido=true, error-uso=false
hashchange: campo=00000000, recibo-válido=true, dice-coincide=true
```

### H1 — U+2003 como único valor esperado omite la comprobación

- **Severidad: medio.** `web/verify/index.html:305` decide si se proporcionó una huella mediante `huellaEsperada.value.trim() !== ""`. JavaScript `trim()` elimina U+2003, aunque PROTOCOL §3.4 exige rechazarlo como error de uso. La página pasa opciones vacías a `verifyReceipt` (`index.html:314–315`) y muestra «✔ Recibo válido»; `normalizeFingerprint` sí lo rechaza (`sdk/ts/src/policy.ts:649–659`). También ocurre con U+000B. Es un caso de **valor suministrado pero descartado**, no una colisión de SHA-256.
- **Reproducción y salida real:** primera línea del comando común anterior. Prueba adicional ejecutada con el bundle: `"\u2003" trim-empty true normaliza ERROR: huella mal formada: " " no es una cifra hexadecimal ni un separador`.
- **Arreglo propuesto:** considerar ausente únicamente `value === ""`; para toda cadena no vacía llamar a `normalizeFingerprint`, incluidos blancos. Si se desea admitir un campo formado solo por los seis separadores, debe seguir siendo error por longitud cero. Añadir prueba de la **UI**, no solo de la función del bundle, con U+2003 y U+000B como contenido íntegro del campo.

### H2 — Un cambio de fragmento deja visible un «coincide» obsoleto

- **Severidad: medio.** `web/verify/index.html:194–204` copia el nuevo `location.hash` al campo en el evento `hashchange`, pero no invalida ni recalcula `#salida`; `index.html:289–319` solo calcula un dictamen al pulsar «Verificar». Con un recibo válido y una huella inicialmente correcta, al cambiar a `#huella=` seguido de 64 ceros, el campo dice `00000000…` mientras la tarjeta sigue mostrando **«✔ Recibo válido» y «✔ La huella de la política coincide con la esperada»**. La comparación correcta del bundle no se ejecutó de nuevo. También puede ocurrir al editar manualmente los campos después de verificar.
- **Reproducción y salida real:** segunda línea del comando común anterior; primero se pulsa Verificar con la huella correcta del vector `valido-1-cosignature.json`, después se simula `hashchange` a 64 ceros. Salida: `hashchange: campo=00000000, recibo-válido=true, dice-coincide=true`.
- **Arreglo propuesto:** borrar de inmediato el dictamen al cambiar cualquier entrada relevante (`input` de recibo, política y huella esperada; `hashchange`); alternativamente revalidar y recalcular. Asociar cada ejecución asíncrona a una versión de las entradas y no pintar resultados que finalizaron después de un cambio.

## Comprobaciones sin hallazgos confirmados

- **JCS, árbol validado y separación de dominio (Go y bundle TS/página):** `python3 testdata/vectors/policy-fingerprint/generar.py --check` produjo `policy-fingerprint: 47 casos de huella y 25 de normalización (coinciden)`. `go test ./internal/policy ./cmd/nucleo -run 'TestHuella|TestNormalizeFingerprint|TestPolicyFingerprint|TestVerifyReceiptExpectFingerprint|TestSyncImprimeLaHuella|TestReconcileImprimeLaHuella' -count=1` produjo `ok .../internal/policy` y `ok .../cmd/nucleo [no tests to run]`; estos últimos requieren la etiqueta de compilación `testhooks`. Con `go test -tags testhooks ./cmd/nucleo -run 'TestPolicyFingerprintDaLaHuellaDeLosVectores|TestVerifyReceiptExpectFingerprint|TestSyncImprimeLaHuella|TestReconcileImprimeLaHuella' -count=1`, salida `ok .../cmd/nucleo`. Esto abarca orden UTF-16, escapes y cortes de los vectores existentes; no constituye una prueba exhaustiva de todos los caracteres Unicode.
- **Bundle de la página:** ejecuté `node -e 'const fs=require("fs"),vm=require("vm");global.crypto=require("crypto").webcrypto;vm.runInThisContext(fs.readFileSync("web/verify/nucleo-verify.js","utf8"));const v=JSON.parse(fs.readFileSync("testdata/vectors/policy-fingerprint/fingerprint.json","utf8"));(async()=>{let ok=0,bad=0;for(const c of v.cases){try{let h=await NucleoVerify.policyFingerprint(c.text);if(c.valid&&h===c.fingerprint)ok++;else bad++}catch(e){if(!c.valid&&e.reason===c.reason)ok++;else bad++}}console.log("bundle fingerprints:",ok,"ok,",bad,"diferentes")})();'`; salida real: `bundle fingerprints: 47 ok, 0 diferentes`.
- **Cobertura declarada de vectores:** conteo ejecutado de `fingerprint.json`: `{'politica': 22, 'invariancia': 12, 'cambio': 7, 'sin-huella': 6}`; de `normalizacion.json`: `{'True': 13, 'False': 12}`. Comparación ejecutada contra `testdata/vectors/policy/`: `políticas válidas: 22 cubiertas: 22 faltantes: []`. `generar.py --check` comprueba reproducibilidad, hash independiente y relaciones declaradas; la **validez** de los casos nuevos no se deduce del generador sino de las pruebas de los lectores, como advierte `generar.py:11–16`. La prueba del bundle (`sdk/ts/test/huella.test.ts:40–97`) comprueba la API del bundle, **no** el código de la interfaz de `index.html`: por eso H1 y H2 no las detectan los 47/25 vectores.
- **Normalización Go/TS/PHP inspeccionada:** conjuntos explícitos de seis separadores en `internal/policy/huella.go:37–39,101–118`, `sdk/ts/src/policy.ts:642–659` y `sdk/php/src/Policy.php:78,158–169`; no encontré un séptimo separador aceptado en esas funciones. El desvío confirmado está en el guard de la página, antes de llamar al normalizador. En la página la huella del fragmento se asigna a `.value` (`index.html:194–202`), no a HTML; la salida de la huella se escapa (`web/verify/dictamen.js:115–142`). No se confirmó inyección mediante el fragmento.
- **Rutas CLI:** la lectura estricta precede a las huellas en `cmd/nucleo/huella.go:44–57` y `verify_receipt.go:61–71`; `reconcile.go:90–105` informa `null` sin fichero; `sync.go:612–622` vuelve a leer/validar la propuesta antes de calcular su huella. Las pruebas CLI con `testhooks` indicadas arriba pasaron. No se confirmó una huella de documento rechazado en esas rutas.

## Sospechas sin confirmar y límites de ejecución

- **PHP:** `php -v` devolvió `/bin/bash: line 1: php: command not found`; no se ejecutaron `Policy::fingerprint`, `Verifier::verify` ni los 47/25 vectores en PHP. Su serialización de cadenas y orden UTF-16 (`sdk/php/src/Policy.php:184–221`) se inspeccionaron, pero no se declara equivalencia dinámica con Go/TS.
- **Carrera de interfaz asíncrona:** `web/verify/index.html:315` espera a `verifyReceipt` y luego pinta el resultado sin comprobar que los campos sigan iguales. Cambiar entradas durante esa espera podría pintar un dictamen anterior encima de las nuevas; no se hizo reproducción temporizada. Distinto del caso de objeto TS cambiado durante `await` ya asignado al Sprint 48.

**Estado del trabajo:** ninguna modificación al repositorio; el informe se guarda fuera del vault y del repo. La revisión no ejecutó `./scripts/compuerta.sh` porque esta tarea era de solo informe y el entorno no dispone de PHP.

## Cierre

| Hallazgo | Commit | Test |
|---|---|---|
| H1 — U+2003 como único valor omite la comprobación (= H5 de la B) | `f4a8744` fix(web): un blanco raro no apaga la comparación, y cambiar una entrada borra el veredicto | `sdk/ts/test/pagina.test.ts`, «la página: un blanco raro no apaga la comparación (H5)», con U+2003, U+3000, BOM, VT y U+2028 |
| H2 — un cambio de fragmento deja un «coincide» obsoleto (= H6 de la B) | `f4a8744` | `sdk/ts/test/pagina.test.ts`, «la página: cambiar una entrada borra el veredicto (H6)» |
| Sospecha: carrera de la interfaz asíncrona | `f4a8744` (contador de generación) | «un resultado que termina después de un cambio no se pinta» |

PHP, que esta revisión no pudo ejecutar, lo ejecutó la B. Ninguno de los dos hallazgos salió en una versión
publicada: la huella está en `[Unreleased]`.
