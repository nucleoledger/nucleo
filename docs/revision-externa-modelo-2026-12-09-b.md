> **Registro versionado (Sprint 49).** Revisión **B** del 2026-12-09: Claude Code (Opus 5.5), en una sesión aparte de la que implementa. **Es de la misma familia de modelo que quien implementa, así que es menos independiente que la A** (`docs/revision-externa-modelo-2026-12-09-a.md`). Sus scripts (`revision-adr036-scripts/`) no están en el repositorio. El texto de abajo es el informe tal como se entregó; solo se añaden este encabezado y la sección «Cierre».
>
> **Nota del arquitecto.** Las dos sesiones de revisión del 2026-12-09 (A y B) usaron el mismo worktree (`~/nucleo-revision`, la ruta fija del prompt), y la A lo quitó antes de que la B terminara. Por eso el arquitecto volvió a verificar por su cuenta H1, H2, H3, H4, H7, H8 y N1 de la B, y H1 y H2 de la A (que son H5 y H6 de la B). La próxima vez, cada revisor tendrá su propia ruta.

# Revisión adversarial: implementación de ADR-036 (huella de la política). Informe B

> **Nota sobre el nombre del fichero.** Al terminar, `revision-adversarial-adr036-2026-12-09.md` ya existía (escrito a las 22:20 por otra sesión sobre el mismo commit). No lo sobrescribí. Ese informe A confirma dos hallazgos de la página, que aquí son H5 y H6 (A los califica de «medio»), y no pudo ejecutar PHP. Este informe B sí ejecutó PHP (XAMPP 8.2.4) y añade H1–H4, H7, H8 y N1.

- **Fecha:** 2026-12-09
- **Commit revisado:** `44895d1` (worktree aparte en `~/nucleo-revision`, en modo detached; sin commits ni cambios en el repo; `git status` vacío al terminar)
- **Alcance:** ADR-036 y su enmienda, PROTOCOL 0.10-draft §3.4, `internal/policy/huella.go`, `sdk/ts/src/{policy,receipt,jcs}.ts`, `sdk/php/src/{Policy,Verifier}.php`, `cmd/nucleo/{huella,verify_receipt,sync,reconcile,policy}.go`, `web/verify/`, y los vectores `testdata/vectors/policy-fingerprint/`.
- **Fuera de alcance, ya conocido (Sprint 48):** (a) objetos de política que se cambian después de leerlos (TS y PHP); (b) un objeto plano de TS que cambia mientras `verifyReceipt` espera; (c) el SDK de PHP promete PHP 8.0 y necesita 8.1.
- **Entorno:** Go 1.27.2, Node 22.23.2, PHP 8.2.4 (XAMPP, `-d extension=sodium`). TS compilado con el `tsc` del checkout principal en un directorio de trabajo temporal; para la página se usó el bundle commiteado `web/verify/nucleo-verify.js`.
- **Scripts:** copiados en `nucleo-revisiones/revision-adr036-scripts/`. Las órdenes de abajo usan `S=<directorio de trabajo>` y `R=~/nucleo-revision`. `norm_extra_test.go` lleva escrita la ruta de `norm.json`: ajústala antes de usarlo con `go test -overlay`.

## Resumen

| # | Hallazgo | Severidad | Dónde |
|---|---|---|---|
| H1 | Ningún vector de huella tiene una cadena que haya que escapar en la JCS. Tres mutantes del JCS de PHP pasan los vectores **y** el diferencial de 26759 políticas. | **medio** | `testdata/vectors/policy-fingerprint/fingerprint.json`; `sdk/php/src/Policy.php:202-222` |
| H2 | TS: un objeto plano, **sin cambiarlo**, que tiene `toJSON` (o getters, o un Proxy) da `valid: true` con la huella esperada coincidiendo, pero el recibo se verificó con otro `origin` | bajo (en la API dice más de lo que es) | `sdk/ts/src/policy.ts:562`, `sdk/ts/src/receipt.ts:439,493,515,520,530,542` |
| H3 | La receta «sin Núcleo» (ADR-036 decisión 2, CLI-JSON) da una huella bien formada y sale con 0 cuando la política es inválida. Esa huella es el SHA-256 de la etiqueta sola. | bajo | `docs/adr/ADR-036…md:125-127`, `docs/CLI-JSON.md:406`, `cmd/nucleo/huella.go:52` |
| H4 | PHP `normalizeFingerprint` acepta UTF-8 inválido: quitar un separador puede formar otro | bajo | `sdk/php/src/Policy.php:160` |
| H5 | Página: un campo «huella esperada» con un blanco de fuera del conjunto (U+3000, VT, BOM, U+2028) se toma en silencio como «sin huella esperada» (= H1 del informe A) | bajo | `web/verify/index.html:305` |
| H6 | Página: tras un `hashchange`, sigue en pantalla «✔ coincide» con la huella anterior (= H2 del informe A) | bajo | `web/verify/index.html:194-204` |
| H7 | Con una política inválida, sin huella (`null`), los SDK dicen `policy_fingerprint_mismatch` («la política no es la de tu contrato») | bajo | `sdk/ts/src/receipt.ts:327-328`, `sdk/php/src/Verifier.php:72-75` |
| H8 | Con una política válida sin `signerKey`, la CLI da error de uso (1), sin huella ni mismatch. TS y PHP dan la huella y `policy_fingerprint_mismatch`. | bajo | `cmd/nucleo/verify_receipt.go:73` |
| N1 | PHP `fromArray` no puede expresar un testigo llamado `"0"` | nota | `sdk/php/src/Policy.php` (`fromArray`) |

Sin hallazgos: la JCS entre los cuatro verificadores, PHP incluido (84 casos raros), la normalización con Unicode válido (55 casos, PHP incluido), la inyección por `#huella=`, la reproducción de los vectores con `generar.py --check`, la separación de dominio, y de dónde sacan la política `sync` y `reconcile`. El detalle está al final.

---

## H1 (medio): los vectores de huella no cubren los escapes de la JCS

**El problema.** G68 dice que los 47 casos de `fingerprint.json` fijan la huella en los tres verificadores. Pero en ninguno aparece, ni en un nombre ni en el `origin`, un carácter que la JCS tenga que escapar: `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`, un control `\u00xx` o DEL. Solo dos tipos de caso se acercan: no-ASCII del BMP (`origin-unicode`, `utf16-orden-*`) y astral (`surrogate-par`). Los escapes de **entrada** (`a`, `\/`) se deshacen al leer y no ejercitan la salida. Así que la rama de escapes de `jcsCadena` (PHP, código nuevo de ADR-036) y la de `escapar` (TS, compartida con `isCanonicalJCS`) no tienen ningún vector de huella.

**Reproducción 1: qué contienen los vectores.**

```bash
cd $R/testdata/vectors/policy-fingerprint && python3 -I - <<'EOF'
import json
for c in json.load(open('fingerprint.json'))['cases']:
    j=c.get('jcs') or ''; f=[]
    if '\\u00' in j: f.append('ctl-u')
    for e in ['\\b','\\f','\\n','\\r','\\t','\\"','\\\\']:
        if e in j: f.append(e)
    if any(ord(ch)>0xffff for ch in j): f.append('astral')
    if any(0x80<=ord(ch)<=0xffff for ch in j): f.append('bmp-nonascii')
    print(c['name'], f)
EOF
```

En la salida, solo `politica-valida-origin-unicode` (`bmp-nonascii`), `politica-valida-surrogate-par` (`astral`) y los tres `utf16-orden-*` (`astral`, `bmp-nonascii`) tienen alguna marca. Ningún caso tiene un escape de salida.

**Reproducción 2: mutantes del JCS de PHP.** Se mutó una **copia** de `sdk/php` en el directorio de trabajo y se pasaron la suite de PHP y el catálogo del diferencial:

| mutante (en `jcsCadena`) | `php sdk/php/test/run.php` | diferencial (5393 políticas que Go acepta) |
|---|---|---|
| M1: borrar `$c === '"' => '\\"'` (línea 210) | ✔ coincide con los vectores | 0 distintas |
| M2: `\\u%04x` → `\\u%04X` (línea 217) | ✔ | 0 distintas |
| M3: borrar `$o === 0x0a => '\\n'` | ✔ | 0 distintas |
| M4: borrar `$c === '\\' => '\\\\'` (línea 211) | ✔ | **1 distinta** |

```bash
# el catálogo del diferencial, con la huella de Go
NUCLEO_DIFERENCIAL_OUT=$S/catalogo.json go test -count=1 ./internal/receipt -run '^TestDiferencialGeneraCatalogo$'
#   → 26759 políticas, 5393 válidas en Go (se extraen a $S/validas.json)
# por cada mutante: copiar sdk/php, aplicar el sed y
php.exe -d extension=sodium mut/sdk/php/test/run.php                  # → "✔ el SDK de PHP coincide con los vectores compartidos"
php.exe -d extension=sodium php-cat.php mut/sdk/php/autoload.php validas.json
#   base: 5393 válidas en Go; distintas: 0      M1: distintas: 0
#   M2:   distintas: 0                          M3: distintas: 0
#   M4:   distintas: 1  (ej: "origin":"nucleoledger.com\\\/mi-empresa")
```

Un PHP que no escape `"` da otra huella que Go en cuanto un nombre de testigo lleve una comilla, y nada lo detecta. Los nombres de testigo son texto libre que elige quien escribe la política. Hoy no hay divergencia: ver «JCS entre los cuatro verificadores» abajo. El hueco está en la red de seguridad.

**Arreglo.** Vectores nuevos en `fingerprint.json`, con permiso del dev porque es `testdata/vectors/`: un testigo y un `origin` que lleven `"`, `\`, `\b\f\n\r\t`, un control como `\u0001` (cubre `%04x` en minúsculas), DEL (literal), U+2028/U+2029 (literales) y U+FEFF dentro de la cadena. `casos.py` ya los genera con su referencia Python. Repetir los mutantes M1–M4, y los mismos sobre `escapar` de TS, hasta que caigan.

---

## H2 (bajo): TS, un objeto con `toJSON` hace que la huella no sea la de la política con que se verificó

**El problema.** `verifyReceipt(recibo, objeto)` valida, y resume en la huella, `JSON.stringify(objeto)` (`policy.ts:562`): si el objeto tiene `toJSON`, eso es lo que devuelve `toJSON`. Pero `verificar` compara el `origin` y calcula los key IDs con `policy.origin` (`receipt.ts:439,493,515,520,530,542`), que se lee del objeto y no de la política validada. El objeto **no se cambia** en ningún momento, así que esto no es (a) ni (b). La causa sí es la misma: se vuelve a leer el objeto de quien llama en vez de usar una sola instantánea validada. Un getter o un `Proxy` sobre `origin` hacen lo mismo.

**Reproducción** (`tojson.mjs`, con el recibo y la política de `web/verify/ejemplo.js`):

```bash
node tojson.mjs $S/tsdist $R/web/verify/ejemplo.js
```

```
huella de X: 78f7432a5e649461bfbd22295d63d36a9d71e0289560addd3fb80f0271a40528
con X → { valid: true, huella_es_la_de_X: true, reasons: [] }
con P → { valid: false, huella_es_la_de_X: true,
          reasons: [ 'el recibo es del log "nucleoledger.com/recibos" y la política espera "atacante.example/otro-log"', … ] }
con Q → { valid: true,
          huella: '06638a6dca31badbd07b9ef9f4faf760816ca79454c789ea2912682a6110703c',
          es_la_de_Xp: true,
          origin_de_Xp: 'otro.example/log-del-contrato',
          origin_del_checkpoint: 'nucleoledger.com/recibos' }
```

`Q = { ...X, toJSON() { return Xp } }`, donde `Xp` es `X` con otro `origin`. El resultado sale `valid: true`, `expectedPolicyFingerprint` coincide con la huella de `Xp`, y sin embargo `Xp` dice `origin: "otro.example/log-del-contrato"` mientras el recibo es de `nucleoledger.com/recibos`. En la API, «la huella que ves es la de la política con la que se verificó» resulta falso.

**Por qué bajo.** Hace falta controlar cómo se construye el objeto dentro del proceso, y las claves sí salen de la política validada: un log ajeno no pasa. Lo que se puede alterar es el `origin`.

**Arreglo** (lo cubre el de (a)/(b) si se hace así): validar **una vez**, al entrar en `verifyReceipt`, y usar ese mismo `Policy` validado para todo. `verificar` debe usar `claves.origin` (que ya existe en `ClavesDePolitica`) en lugar de `policy.origin`, y `conHuella` debe tomar la JCS de ese mismo objeto validado. Test: un objeto con `toJSON` y otro con un getter de `origin`; en los dos, `policyFingerprint` tiene que ser la del `origin` con que se comparó. Conviene añadir este caso a los tests del Sprint 48.

---

## H3 (bajo): la receta «sin Núcleo» da una huella para una política inválida

**El problema.** La receta de ADR-036, decisión 2, que CLI-JSON y el comentario de `cmd/nucleo/huella.go:52` repiten, es `{ printf '<etiqueta>\n'; <jcs> politica.json; } | sha256sum`. Si la JCS falla (`nucleo policy canonical` o el script de Python) no escribe nada en stdout, `sha256sum` resume solo la etiqueta, y el pipeline sale con 0 porque no hay `pipefail`. El resultado son 64 cifras hex, idénticas para cualquier política inválida. Va contra G68 («solo la tiene una política válida») en el procedimiento documentado para terceros.

**Reproducción:**

```
$ { printf 'nucleoledger.com/policy-fingerprint@v1\n'; nucleo policy canonical --policy-file invalida.json; } | sha256sum; echo "exit=$?"
error: la política "invalida.json" no es válida: política inválida: quorum 0 con 1 testigos
f05812c5c4b7a8fd0a33b89af6150015a3440fee0254488cc426369fe877af51  -
exit=0
$ printf 'nucleoledger.com/policy-fingerprint@v1\n' | sha256sum
f05812c5c4b7a8fd0a33b89af6150015a3440fee0254488cc426369fe877af51  -
$ { printf '…@v1\n'; python3 jcs_politica.py repetido.json; } | sha256sum; echo "exit=$?"   # el script de la ADR, tal cual
miembro repetido
f05812c5c4b7a8fd0a33b89af6150015a3440fee0254488cc426369fe877af51  -
exit=0
```

**Arreglo.** Una receta que falle si la JCS falla, por ejemplo:

```bash
c=$(nucleo policy canonical --policy-file politica.json) && \
  printf 'nucleoledger.com/policy-fingerprint@v1\n%s' "$c" | sha256sum
```

`$(…)` solo quita saltos de línea finales, y una JCS termina en `}`. Otra opción es `set -o pipefail`. Además, documentar que `f05812c5…` es «la etiqueta sin política» y que nunca es una huella. Barato: que `normalizeFingerprint` o `--expect-fingerprint` rechacen ese valor como huella esperada. Corregirlo en la ADR es decisión del dev; CLI-JSON y el comentario de `huella.go` se pueden cambiar sin ADR.

---

## H4 (bajo): PHP normaliza UTF-8 inválido cuando quitar un separador forma otro

**El problema.** `normalizeFingerprint` hace `str_replace` de seis secuencias de **bytes** sobre una cadena que no valida antes como UTF-8 (`Policy.php:160`). Las sustituciones van una tras otra, así que quitar `" "` puede juntar `C2`+`A0` en un NBSP, que se quita después. Va contra «ningún otro carácter» (§3.4 y la enmienda). Go rechaza los mismos bytes porque los recorre como runas (U+FFFD), y TS no puede representarlos.

**Reproducción** (`norm-bytes.php`):

```
C2 20 A0 (C2 suelto, espacio, A0 suelto)           utf8_valido=NO  ACEPTA → 9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a
E2 80 C2 A0 AF (NBSP dentro de un NNBSP partido)   utf8_valido=NO  ACEPTA → 9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a
C2 09 A0                                           utf8_valido=NO  ACEPTA → 9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a
A0 suelto (control)                                utf8_valido=NO  rechaza: huella mal formada: …

$ nucleo verify-receipt --receipt /nonexistent --policy-file valida-minima.json --expect-fingerprint "9c2dbd81"$'\xC2 \xA0'"5a5c…"
error: --expect-fingerprint: huella mal formada: '�' no es una cifra hexadecimal ni un separador. …   (exit=1)
```

No es inseguro, porque lo que queda son 64 hex correctas, pero los tres verificadores dejan de quitar «exactamente estos seis».

**Arreglo.** `if (!Utf8::valid($s)) throw new \InvalidArgumentException(...)` antes del `str_replace`, o recorrer por puntos de código como Go. Test en `run.php` con `"\xC2 \xA0"`. Los vectores JSON no pueden expresar bytes inválidos, así que este test va aparte.

---

## H5 (bajo): página, blancos de fuera del conjunto en el campo = «sin huella esperada»

Es el mismo hallazgo que H1 del informe A, que lo reprodujo con U+2003. **El problema.** `index.html:305` decide si hay huella esperada con `huellaEsperada.value.trim() !== ""`. `trim()` de JS quita todo el espacio Unicode. Un campo con solo esos caracteres, sea tecleado o llegado por `#huella=`, no compara ni da error de uso: se verifica como si no hubiera huella esperada. §3.4: «any other whitespace … is a usage error».

**Reproducción** (`pagina.mjs`, que ejecuta el `<script>` de `index.html` con un DOM mínimo, el bundle commiteado y `dictamen.js`):

```
#huella=<la buena>               campo="78f7…0528"      → coincide | ✔ Recibo válido
#huella=%E3%80%80 (U+3000)       campo="　"             → sin-esperada | ✔ Recibo válido
#huella=%0B (VT)                 campo="\u000b"         → sin-esperada | ✔ Recibo válido
#huella=%EF%BB%BF (BOM)          campo="﻿"              → sin-esperada | ✔ Recibo válido
#huella=%E2%80%A8 (U+2028)       campo=" "              → sin-esperada | ✔ Recibo válido
```

Los cuatro verificadores rechazan esos valores en `normalizeFingerprint`: lo comprueba el diferencial de normalización de abajo. El fallo está solo en la condición de la página. Califico «bajo» porque quien puede tocar el enlace también puede quitar `#huella=` entero; el informe A lo califica «medio».

**Arreglo.** Tratar como ausente solo `value === ""`; cualquier otra cosa pasa por `normalizeFingerprint`, y si falla, «✘ La huella esperada no es una huella». Test de la interfaz, no solo del bundle, con U+3000 y BOM.

---

## H6 (bajo): página, veredicto viejo tras `hashchange`

Es el mismo hallazgo que H2 del informe A. **El problema.** `huellaDelEnlace` (líneas 194-204) actualiza el campo cuando cambia el fragmento, pero no borra `#salida`. Además, un enlace nuevo **sin** `#huella=` deja en el campo la huella anterior; esto último no lo recoge el informe A.

**Reproducción** (`pagina.mjs`):

```
hashchange: antes                              campo="78f7…0528"   → coincide | ✔ Recibo válido
hashchange: después, sin pulsar Verificar      campo="00000000…"   → en pantalla: coincide | ✔ Recibo válido
hashchange a un enlace sin #huella             campo="00000000…"   (el campo conserva la anterior)
```

**Arreglo.** En `hashchange`, y también en `input` del campo, de la política y del recibo, vaciar `#salida`. Con un fragmento sin `huella=`, vaciar el campo si lo había rellenado el enlace anterior.

---

## H7 (bajo): `policy_fingerprint_mismatch` con una política sin huella

**El problema.** Si la política es inválida, `huella` es `null`, y `null !== esperada` añade `policy_fingerprint_mismatch` como primer motivo (`receipt.ts:327-328`, `Verifier.php:72-75`). La página lo traduce como «La política no es la de tu contrato: su huella no es la esperada». No se comparó nada, y la política puede ser la del contrato: por ejemplo, una con un miembro de una versión futura del protocolo, que este SDK rechaza (ADR-036 §1, «falla cerrado»). La contraparte acabaría acusando al emisor de cambiarle la política.

**Reproducción:**

```
TS  inválida (quorum 0): {"valid":false,"policyFingerprint":null,"reasons":["policy_fingerprint_mismatch","la política no se pudo leer: quorum 0 con 1 testigos"]}
PHP inválida (quorum 0): {"valid":false,"policyFingerprint":null,"reasons":["policy_fingerprint_mismatch","la política no se pudo leer: quorum 0 con 1 testigos"]}
```

La página no llega a este caso porque valida la política antes. Sí llega un ERP con el SDK.

**Arreglo.** Con `huella === null`, no añadir el motivo de mismatch: el recibo ya no vale por la política. Si se quiere un literal, que sea otro (p. ej. `policy_invalid_no_fingerprint`). Ajustar la frase de G69 y los tests.

---

## H8 (bajo): CLI y SDK difieren con una política válida sin `signerKey`

**El problema.** `verify-receipt` comprueba `RequireSignerKey` antes de comparar la huella (`verify_receipt.go:73`): sale con 1 (uso), sin `policyFingerprint` y sin `policy_fingerprint_mismatch`, aunque se haya pasado `--expect-fingerprint` y no coincida. TS y PHP devuelven la huella y el motivo. G69 dice «en los tres verificadores» y G70 «la suya, valga o no el recibo». La política es válida y tiene huella: `nucleo policy fingerprint` la da.

**Reproducción:**

```
$ nucleo verify-receipt --json --receipt recibo.txt --policy-file pol-sin-signer.json --expect-fingerprint 000…000
{ "error": "la política \"pol-sin-signer.json\" no trae signerKey, …", "error_class": "usage", "exit_code": 1, "ok": false }   exit=1
$ nucleo policy fingerprint --json --policy-file pol-sin-signer.json
{ "ok": true, "policy_fingerprint": "609aa573e330fc0ef9b078cae5965cb4c81d3e781f26801eecdd51974dcf072c" }
TS : {"valid":false,"policyFingerprint":"609aa573…072c","reasons":["policy_fingerprint_mismatch","la política no se pudo leer: falta signerKey: …"]}
PHP: {"valid":false,"policyFingerprint":"609aa573…072c","reasons":["policy_fingerprint_mismatch","la política no se pudo leer: falta signerKey: …"]}
```

**Arreglo** (decisión del dev): o la CLI compara la huella antes de exigir `signerKey` y, si no coincide, informa el mismatch con su huella (código 2), o G69/G70 dicen explícitamente que una política sin `signerKey` es error de uso en la CLI. Lo primero alinea los tres. Si la decisión es cambiar el código de salida, revisar los vectores `cli-json`.

---

## N1 (nota): PHP `fromArray` no admite un testigo llamado `"0"`

`json_encode(['0' => K])` es una **lista** (`[K]`), así que `fromArray` rechaza una política que `fromText` y TS (`validatePolicy`) aceptan:

```
fromText, testigo "0": 61169edbeb2232974fffbe6d221ba9d9e59d5356890b15195058a1ab414f170c
fromArray, testigo "0": rechaza: valor no admitido en una política (… objetos de testigos …)
TS validatePolicy, testigo "0": 61169edbeb2232974fffbe6d221ba9d9e59d5356890b15195058a1ab414f170c
```

Falla cerrado, sin una huella equivocada. Arreglo: `json_encode` con `(object)` en `witnesses` y `retiredErasureKeys`, o documentarlo.

---

## Áreas sin hallazgos (ejecutado)

**JCS entre los cuatro verificadores, PHP incluido: sin divergencias.** `casos.py` genera 74 políticas. Los nombres de testigo y los `origin` llevan `"`, `\`, `\u0000`, `\u001f`, `\b\f\n\r\t`, DEL literal y escapado, U+2028/2029 literales y escapados, U+FEFF dentro, U+FFFF, U+E000, astrales literales, escapados y con hex en mayúsculas, U+10FFFF, `\/`, NFC frente a NFD, `<script>&` y un espacio. Hay órdenes de miembros que difieren entre UTF-8, punto de código y UTF-16 (``, `😀`, `￿`, `｡`, `\u0000`, `𐀀`…), prefijos (`a`/`ab`/`abc`), números límite e inválidos (`1.0`, `1e0`, `-0`, `01`, `0`, cortes `2^53`, `0.0`, `1e3`, `00`…), repetidos tras escape (`w`/`w`, astral en minúsculas y mayúsculas), y blancos fuera de JSON (NBSP, VT, FF). Resultado de `compara.py`, que cruza la referencia Python con la JCS de la decisión 2, la CLI de Go, la biblioteca TS, el bundle y PHP: `distintos: 0 de 74`. Además, 10 políticas con bytes UTF-8 inválidos en un nombre (overlong, surrogates en CESU, >U+10FFFF, F5, truncado, continuación suelta, NUL literal): Go y PHP rechazan las mismas 9 y dan la misma huella para U+FFFE.

**Normalización con Unicode válido: sin divergencias.** 55 entradas: los seis separadores, 18 blancos de fuera del conjunto (VT, FF, NEL, U+1680, U+2000, U+2003, U+2007, U+2009, ZWSP, ZWJ, U+2028/2029, U+205F, U+3000, BOM, NUL, SHY, WJ), solos e intercalados, y además mayúsculas, ancho completo, `0x`, guiones, 63/65/16 cifras, vacío, Kelvin (U+212A), `İ` y CRLF final. Go (con un test añadido por `-overlay`, sin tocar el árbol), TS, bundle y PHP dan el mismo resultado en las 55 (`distintos: 0 de 55`). Todos aceptan exactamente los seis separadores, las mayúsculas, «todos los seis» y el CRLF final. `normalizacion.json` cubre las mutaciones naturales: `unicode.IsSpace` y `\s` de JS caen con U+2003, VT y U+3000; `ctype_space` cae con VT. Lo único que no cubre son los bytes inválidos (H4), que un vector JSON no puede expresar.

**`#huella=`: sin inyección.** `#huella=%3Cimg%20src%3Dx%3E` termina en «✘ La huella esperada no es una huella», con el texto escapado. `NUCLEO_HUELLA_HTML` solo pinta valores ya normalizados (64 hex) y además los escapa. `#x&huella=` se lee bien. Con `#huella=A&huella=B` gana la primera, sin aviso (se podría avisar, pero no es un fallo).

**Vectores.** `python3 -I generar.py --check` → `policy-fingerprint: 47 casos de huella y 25 de normalización (coinciden)`, exit 0. La separación de dominio, comprobada a mano: `sha256sum` del texto de `valida-minima` = `b67a22e8…` (`file_sha256`); `nucleo policy canonical | sha256sum` = `df5111fb…` (`jcs_sha256`); con la etiqueta delante = `9c2dbd81…` = `nucleo policy fingerprint` = `HUELLA_ADR`. `generar.py` toma las válidas con `os.listdir` (22 = las 22 de `testdata/vectors/policy/`), así que un vector válido nuevo no se queda fuera en silencio. Las cifras de G68 son ciertas: 47 casos; 26759 políticas mutadas de las que 5393 aceptan los tres. Los tests de Go (`./internal/policy`, y en `./cmd/nucleo` con `-tags testhooks`: `TestPolicyFingerprintDaLaHuellaDeLosVectores`, `TestPolicyUsoMal`, `TestVerifyReceiptExpectFingerprint`, `TestSyncImprimeLaHuella`, `TestReconcileImprimeLaHuella`) pasan en el commit revisado. La salvedad de los vectores es H1.

**De dónde sacan la política `sync` y `reconcile`.** `policyFlags.resolve` (`cmd/nucleo/policy.go:89`) prohíbe combinar `--policy-file` con las banderas sueltas, así que la huella impresa siempre es la del documento que se usa. La propuesta de `sync` pasa por `json.Marshal` → `policy.Parse`. Con `signerKey` y `logMLDSAKey` en el fichero, propuesta y fichero dan el mismo árbol y `distintas()` es falso, así que el mensaje «la propuesta añade X» solo sale cuando de verdad se añade X.

**La JCS en Go.** Sale del árbol del lector (`huella.go:42-68`), no de `File`. `TestHuellaSinParseEsVacia` cubre el caso de un `File` hecho a mano. Los números van como `json.Number`, y el lector solo admite `0|[1-9][0-9]*` ≤ 2^53 − 1, así que el `formatES6` de `internal/jcs` no cambia ninguno.

## Sospechas sin confirmar (no ejecutadas)

1. **`sync` con una propuesta inválida.** Si `policy.Parse` de la propuesta fallara, `policy_fingerprint` saldría `null`, `policy_file_fingerprint` saldría con valor y en texto no se imprimiría ninguna huella ni ningún aviso (`sync.go:612-623,638-641`), mientras `policy` se imprime igual. Solo puede pasar si la `signerKey` que se añade coincide con la `erasureKey` o una retirada del fichero, y la apertura del ledger probablemente ya lo rechaza (ADR-033: «la comprueba quien abre»). No lo construí. Arreglo barato: si la propuesta no es válida, error y no una política impresa.
2. **Doble clic, o un campo cambiado mientras se verifica** (también en el informe A). El veredicto que se ve es el de la verificación que termine última, que puede no ser la del valor actual. No lo reproduje; quedaría cubierto con el arreglo de H6 más un contador de generación.
3. **`<input type="text">` en un navegador real** quita LF/CR al asignar `value`, así que el «se admiten saltos de línea» de la página nunca llega a `normalizeFingerprint`. Si es así, es inocuo, porque son separadores. No lo probé en un navegador.
4. **`verify-receipt` con un recibo ilegible** (fichero que no existe o > 1 MiB) sale sin `policyFingerprint`, aunque G70 dice «valga o no el recibo». Lo vi en el código (`verify_receipt.go:78-81`), no lo ejecuté aparte. Si se considera que «no es un recibo», no es un hallazgo.

## Cierre

| Hallazgo | Commit | Test |
|---|---|---|
| H1 — los vectores no cubrían los escapes de la JCS | `5dd239f` test(vectores): la huella fija también los escapes de la JCS | cuatro casos nuevos en `fingerprint.json` (47 → 51); las cuatro mutaciones de `jcsCadena` (PHP) y las cuatro de `escapar` (TS) caen |
| H2 — un objeto con `toJSON` (o getters, o un Proxy) | `439189e` (Sprint 48) fix(sdk-ts): verifyReceipt verifica y da la huella de una sola instantánea | verificado por el arquitecto contra `23a8760`: `valid: false`, con la huella de la política con la que se verificó |
| H3 — la receta «sin Núcleo» daba `f05812c5…` | `6f737c6` fix: la huella de la etiqueta sola nunca es una huella esperada, y la receta falla si la JCS falla | receta nueva probada con `nucleo` y con el script de la ADR; `normalizacion.json` (25 → 27); `internal/policy/huella_test.go#TestNormalizeRechazaLaHuellaDeLaEtiquetaSola` |
| H4 — PHP normalizaba UTF-8 inválido | `7099a9f` fix(sdk-php): la huella tecleada exige UTF-8 válido y fromArray admite cualquier nombre de testigo | `sdk/php/test/run.php`, «normaliza: UTF-8 inválido» |
| H5 y H6 — la página (= H1 y H2 de la A) | `f4a8744` fix(web) | `sdk/ts/test/pagina.test.ts` |
| H7 — «no coincide» con una política sin huella | `d0f3f4b` fix(sdk): sin huella no hay «no coincide» | `sdk/ts/test/huella.test.ts` y `sdk/php/test/run.php` |
| H8 — la CLI cortaba por la signerKey antes del «no coincide» | `a90bd00` fix(cli): con la huella distinta, verify-receipt lo dice aunque falte signerKey | `cmd/nucleo/huella_cli_test.go#TestVerifyReceiptHuellaDistintaSinSignerKey` |
| N1 — `fromArray` y un testigo `"0"` | `7099a9f` | `sdk/php/test/run.php`, «fromArray: testigo "0"» |
| Sospecha 1 — `sync` con una propuesta inválida | `e8b42df` test(sync): sin cambio de código, la apertura ya lo impide | `cmd/nucleo/policy_test.go#TestSyncNoProponeUnaPoliticaInvalida` |
| Sospecha 2 — doble clic o campo cambiado al verificar | `f4a8744` (contador de generación) | «un resultado que termina después de un cambio no se pinta» |
| Sospecha 4 — recibo ilegible sin `policyFingerprint` | el commit de documentos del Sprint 49: G70 dice ahora que un fichero de recibo que no se puede leer es un error de uso, y «valga o no el recibo» se refiere a un recibo leído | — |

La sospecha 3 (un `<input type="text">` quita LF y CR) no se probó: si es así, es inocua, porque son
separadores. N1 existe desde v0.2.0-alpha y va en «Fixed» del CHANGELOG; lo demás no salió en una versión
publicada.
