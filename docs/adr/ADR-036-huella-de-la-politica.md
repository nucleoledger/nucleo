# ADR-036-huella-de-la-politica

**Estado:** ACEPTADA el 2026-12-02 por el dev (Sprint 46), con las decisiones de «Aceptación», al
final; vectores en `testdata/vectors/policy-fingerprint/`; **implementada en el Sprint 47**
(2026-12-03) y **publicada en v0.7.0-alpha** (el SDK, en `@nucleoledger/verify` 0.7.0-alpha.0): Go (`internal/policy/huella.go`, `nucleo policy`, `sync`,
`reconcile`, `verify-receipt --expect-fingerprint`), los SDK de TypeScript y PHP y la página, con
el diferencial comparando la huella (GARANTIAS G68–G70); con la enmienda del 2026-12-09 (Sprint
48), una sola instantánea de la política por verificación (G71); y con la del 2026-12-10 (Sprint 49), la
receta que falla, la huella de la etiqueta sola, la regla de la huella null y el orden de la CLI.
Propuesta el
2026-12-02 (Sprint 45) · **Fecha:** 2026-12-02 · **Fuentes:**
- PROTOCOL 0.9-draft §3.1 («the policy has to arrive authenticated by some other means») y
  §3.2 (la política como formato de cable);
- `docs/GARANTIAS.md`: L21 y la fila sin número de §3.2 («La política tiene que llegar por un
  medio autenticado distinto del ledger», **sin test**);
- ADR-017 (la política, raíz de confianza; `sync` la imprime), ADR-018 (su formato de cable:
  una sola representación), ADR-034 (separación de dominio en el key ID de la ML-DSA-44);
- `internal/policy`, `internal/estricto`, `internal/jcs`; `sdk/ts/src/policy.ts` y
  `sdk/ts/src/jcs.ts`; `sdk/php/src/Policy.php` y `sdk/php/src/Jcs.php`;
- `cmd/nucleo/sync.go` (`politicaDeSalida`, `docDePolitica`), `cmd/nucleo/verify_receipt.go`,
  `docs/CLI-JSON.md` (`sync`, `verify-receipt`).

## El problema

Un recibo de Núcleo se verifica con el recibo y la política del emisor, nada más (PROTOCOL
§3.1). Pero la política es justo lo que un atacante querría cambiar: quien le dé a la
contraparte otra política —otra `logKey`, otros testigos, un `quorum` más bajo, su propia
`erasureKey`— le hace aceptar lo que quiera (L21). Por eso el protocolo dice que la política
tiene que llegar **por un medio autenticado**, y GARANTIAS lo lista como límite: «sin test: no es
comprobable dentro del programa».

El límite es correcto, pero hoy no es operable. «Autenticar» una política significa comparar un
documento JSON de 300 a 3000 caracteres —con la `logMLDSAKey`, más de 2600 son hexadecimal—
entre el emisor y la contraparte. Nadie lo lee por teléfono ni lo pone en un contrato. Y
comparar el fichero byte a byte no sirve: la misma política escrita con otra sangría u otro orden
de miembros es otro fichero, y `sync` la imprime indentada mientras un editor la reformatea.

Lo que falta es **un valor corto y estable que identifique una política**: que el emisor pueda
poner en un anexo del contrato, en la firma de un correo o en la factura, y que la contraparte
compare con lo que le dice su verificador. Dos huellas iguales, dos políticas iguales.

## Decisión

### 1. Lo que entra: la política leída por el parser estricto, en JCS

La huella se calcula sobre la **serialización JCS (RFC 8785) de la política leída y validada**
por el parser de §3.2, no sobre los bytes del fichero.

- **Una política inválida no tiene huella.** Primero se aplica §3.2 entera —tamaño, UTF-8 sin
  BOM, miembros conocidos, ningún `null`, sin miembros repetidos tampoco tras deshacer escapes,
  sin surrogates sueltos, cada regla de cada miembro—, y solo con un documento válido se calcula
  algo. Quien muestra una huella está diciendo «esta política es válida y es esta».
- **Por qué JCS sirve aquí sin la parte difícil.** Una política válida solo tiene objetos,
  cadenas y enteros: `quorum` (≥ 1) y los cortes de `retiredErasureKeys` (`0|[1-9][0-9]*`,
  ≤ 2^53 − 1). No hay fracciones, exponentes, `true`/`false` ni `null`, así que la
  serialización de números de RFC 8785 se reduce a escribir el entero en decimal. Los surrogates
  sueltos ya los rechaza el parser (`invalida-surrogate-suelto`, `invalida-surrogate-bajo-suelto`),
  así que toda política válida es I-JSON y tiene una JCS. Los tres verificadores ya tienen el
  lector estricto y el serializador JCS (`internal/jcs`; el `serializar` de `sdk/ts/src/jcs.ts`
  y el de `sdk/php/src/Jcs.php`, que hoy comprueban la canonicidad del header).
- **Los miembros opcionales.** Ausente es ausente: no se materializa ningún valor por omisión ni
  se añade nada que la política no traiga. Una política sin `signerKey` y la misma con
  `signerKey` son **dos políticas distintas, con dos huellas**, y está bien: no verifican lo
  mismo (sin `signerKey` no se verifica un recibo). Lo mismo con `erasureKey`,
  `retiredErasureKeys` y `logMLDSAKey`. Como §3.2 da una sola representación a cada cosa
  —`retiredErasureKeys: {}` es inválido, `null` es inválido—, «ausente» tiene una sola forma.
- **Un miembro futuro** entra solo: si una versión del protocolo añade un miembro, la huella de
  una política que lo trae lo cubre, y un verificador anterior que no lo conoce rechaza la
  política (§3.2) y no muestra huella. Falla cerrado.

**Descartado:**
- *El SHA-256 de los bytes del fichero.* Lo calcula cualquiera con `sha256sum`, pero la misma
  política reformateada da otra huella: `sync` la imprime con sangría, el integrador la guarda
  compacta, el editor ordena los miembros. Un falso «no coincide» enseña a ignorar la huella.
  Además cubriría lo que no verifica (espacios) y no garantizaría que lo cubierto sea válido.
- *Una codificación propia de la política* (un orden fijo de campos, longitudes delante). Haría
  falta especificarla e implementarla tres veces; JCS ya está en el protocolo (§1), en los tres
  verificadores y en cualquier lenguaje.
- *Solo las claves* (`logKey`, testigos). La política entera decide qué verifica: el `quorum`, los
  nombres de los testigos, la `erasureKey` y los cortes cambian veredictos. Una huella parcial
  dejaría bajar el `quorum` sin que cambie.

### 2. La huella: SHA-256 con separación de dominio, en hexadecimal

```
huella = SHA-256( "nucleoledger.com/policy-fingerprint@v1\n" ‖ JCS(política) )
```

en **hexadecimal en minúsculas, 64 cifras**. El prefijo son los 38 bytes ASCII de
`nucleoledger.com/policy-fingerprint@v1` seguidos de un salto de línea (0x0a), sin nada más;
`JCS(política)` son los bytes UTF-8 de la serialización, sin salto de línea al final.

- **Separación de dominio, como el key ID de ADR-034** (`nucleoledger.com/sig/ml-dsa-44@v1`):
  la huella no se puede confundir con el `sha256sum` de un fichero ni con el SHA-256 de otra cosa
  que Núcleo calcule sobre una JCS (el `payload_hash` de un evento es el SHA-256 de una JCS: sin
  el prefijo, una política y un payload con los mismos bytes darían el mismo valor). El `@v1`
  permite cambiar la regla un día sin que dos reglas den valores comparables.
- **SHA-256** porque ya es la función de todo el protocolo; no entra nada nuevo.

**Sin Núcleo**, con `printf`, `sha256sum` y una JCS independiente. Para una política válida basta
este script de python3, que ordena los miembros por unidades de código UTF-16 como pide RFC 8785
(el orden por defecto de Python es por punto de código, y difiere con caracteres fuera del BMP):

```python
# jcs_politica.py — la JCS de una política YA VÁLIDA (§3.2). No la valida entera:
# rechaza miembros repetidos y valores que una política no tiene, nada más.
import json, sys
def sin_repetidos(pares):
    d = dict(pares)
    if len(d) != len(pares):
        sys.exit("miembro repetido")
    return d
def jcs(v):
    if isinstance(v, dict):
        claves = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs(k) + ":" + jcs(v[k]) for k in claves) + "}"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, bool) or not isinstance(v, int):
        sys.exit("valor que una política válida no tiene")
    return str(v)
with open(sys.argv[1], encoding="utf-8") as f:
    v = json.load(f, object_pairs_hook=sin_repetidos)
sys.stdout.buffer.write(jcs(v).encode("utf-8"))
```

```bash
c=$(python3 jcs_politica.py politica.json) && printf 'nucleoledger.com/policy-fingerprint@v1\n%s' "$c" | sha256sum
# o, con la JCS de Núcleo, que además valida la política entera:
c=$(nucleo policy canonical --policy-file politica.json) && printf 'nucleoledger.com/policy-fingerprint@v1\n%s' "$c" | sha256sum
```

La receta **falla si falla la JCS** (enmienda del 2026-12-10): la primera versión,
`{ printf '…\n'; <jcs>; } | sha256sum`, resumía la etiqueta sola cuando la JCS no salía y
terminaba con 0, y daba `f05812c5…` para cualquier política que no se pudiera serializar.
`$(…)` no pierde nada de la JCS: termina en `}` y no lleva bytes nulos (U+0000 va escapado).

`json.dumps(…, ensure_ascii=False)` escribe las cadenas como RFC 8785: escapa `"`, `\` y los
caracteres de control (los cinco cortos y el resto como `\u00xx` en minúsculas) y deja todo lo
demás literal, `/` incluido. Un surrogate suelto hace fallar el `encode` final.

*Exploración del Sprint 45, no son los vectores:* este script y `internal/jcs.Marshal` dan los
mismos bytes en las 22 políticas válidas de `testdata/vectors/policy/`; y la de `valida-minima`
tiene la huella `9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a`, la misma
que `valida-otro-orden`, `valida-sangrada`, `valida-escape-barra`, `valida-nombre-con-escape` y
`valida-justo-65536` —seis ficheros distintos, una política—. El `sha256sum` de su fichero es
otro (`b67a22e8…`), y el SHA-256 de su JCS sin prefijo, otro más (`df5111fb…`).

**Descartado:**
- *Sin prefijo, SHA-256(JCS).* Se puede confundir con otros hashes de JCS (arriba).
- *BLAKE3, SHA-512/256 u otra función.* Ninguna ventaja que pese frente a una función más en tres
  lenguajes, y menos herramientas para calcularla a mano.
- *Base64 o base32.* Más corta (43 o 52 caracteres), pero peor para leerla en voz alta y para
  compararla a ojo —mayúsculas y minúsculas, `+` y `/`, `0` y `O`—, y una codificación más. El
  hex es lo que ya usan todas las claves de la política.

### 3. Cómo se presenta: los 64 dígitos, en 8 grupos de 8

**El valor de referencia es la huella completa.** Para personas se muestra en ocho grupos de ocho
separados por un espacio:

```
9c2dbd81 5a5c2a1a efbd5d22 db3f81c9 282e7d0d de32c90c 664ea4b2 c5a4463a
```

En `--json` y en los SDK va seguida, 64 caracteres sin espacios, siempre en minúsculas.

**Una huella tecleada se normaliza antes de compararla** (aceptación, decisión 2, y su enmienda
del 2026-12-02): se quitan los separadores —U+0020, U+0009, U+000A, U+000D, U+00A0 y U+202F, y
ningún otro carácter—, se pasa a minúsculas y tiene que quedar exactamente en 64 cifras `[0-9a-f]`; cualquier
otra cosa —63 o 65 cifras, un carácter que no es hexadecimal— es un error de uso, no un «no
coincide». Las minúsculas son cómo se **muestra**; el valor es el mismo con mayúsculas.

**No se ofrece una forma corta como sustituto**, ni de 16 cifras ni de 32:
- 16 cifras hex son **64 bits**. Fabricar una política distinta cuya huella empiece por esos 64
  bits —una segunda preimagen del prefijo— cuesta del orden de 2^64 SHA-256: caro, pero al
  alcance de un atacante con recursos, y la política tiene sitio para variar (los nombres y las
  claves de **sus** testigos los elige él).
- Y peor: si el atacante es el **propio emisor** y quiere dos políticas con la misma huella corta
  —una para el contrato y otra para negar después—, le basta una **colisión**, que en 64 bits
  cuesta unos 2^32 intentos: segundos en un portátil. Con los 256 bits, 2^128: fuera de alcance.
- Un prefijo puede aparecer **además** de la huella como ayuda para encontrarla («la que empieza
  por `9c2dbd81`»), nunca como la cosa que se compara. La sección del protocolo lo dice con un
  MUST NOT.

**Descartado:** *16 cifras como forma «para el teléfono».* Por lo de arriba; y porque leer 64
cifras en ocho grupos lleva un minuto, una vez por política.

### 4. Cambia con cualquier cambio de la política, y eso es lo que tiene que pasar

Cualquier cambio de contenido cambia la huella: añadir o quitar un testigo, cambiar un nombre,
subir o bajar el `quorum`, **rotar la clave de supresión** (la nueva `erasureKey` y la vieja en
`retiredErasureKeys` con su corte, ADR-033), añadir `logMLDSAKey` o `signerKey`. No hay una
«huella de la identidad» que sobreviva a los cambios, porque cada uno de esos cambios es justo lo
que un atacante haría: si la huella no cambiara al bajar el `quorum`, no protegería de bajarlo.

El procedimiento, que va a `docs/OPERACION.md` al implementarse:
1. El emisor cambia su política y calcula la huella nueva (`nucleo policy fingerprint`).
2. **La confirma por el canal autenticado**, como la primera vez —el anexo firmado, la llamada a
   un número conocido—, nunca por el mismo canal que lleva la política nueva: una política y su
   huella llegadas juntas por un correo no autentican nada.
3. La contraparte compara la huella que le da su verificador con la confirmada, y solo entonces
   sustituye la política.

`sync` es el caso que más lo va a provocar: con un `--policy-file` que no trae `logMLDSAKey`
(o `signerKey`), la política que propone (`politicaDeSalida` → `docDePolitica`) le añade esos
miembros, y es **otra** política, con otra huella. `sync` tiene que decir las dos (decisión 5).

### 5. Dónde aparece

| sitio | qué | nombre en `--json` / API |
|---|---|---|
| `nucleo policy fingerprint --policy-file P [--json]` | **orden nueva**, sin ledger, sin passphrase y sin red, como `verify-receipt`: la huella agrupada, o el error de siempre de una política inválida (código 1) | `policy_fingerprint` |
| `nucleo policy canonical --policy-file P` | **orden nueva**: los bytes de `JCS(política)` tal cual, sin salto de línea, para la receta de la decisión 2 y para ver qué se resume | — |
| `nucleo sync` | la huella de la política que **propone** (el miembro `policy`), junto a ella; con `--policy-file` y una propuesta distinta del fichero, también la del fichero, y una línea que diga que son distintas porque la propuesta añade miembros | `policy_fingerprint` y, solo entonces, `policy_file_fingerprint` (aditivos) |
| `nucleo verify-receipt` | la huella de la política con la que verificó, **valga o no el recibo**. Con `--expect-fingerprint H` (normalizada, decisión 3; mal formada, código 1), si no coincide el recibo **no vale**: código 2, con el motivo `policy_fingerprint_mismatch` | `policyFingerprint` (aditivo; los nombres de esta orden son los del resultado de los SDK, CLI-JSON) |
| `nucleo reconcile` | la huella de la política con la que reconcilió, en `--json` y en una línea de texto; sin `--expect-fingerprint` por ahora | `policy_fingerprint` (aditivo) |
| TypeScript | `policyFingerprint(text: string): Promise<string>` —asíncrona porque el SHA-256 es el de WebCrypto, como el resto del SDK—; `policyFingerprint` en el resultado de `verifyReceipt` (`null` si la política no es válida); y la opción `expectedPolicyFingerprint`, que si no coincide da el recibo por no válido con el motivo `policy_fingerprint_mismatch` | `policyFingerprint` |
| PHP | `Policy::fingerprint(string $text): string`; `policyFingerprint` en el resultado de `Verifier`; la misma opción `expectedPolicyFingerprint` con el mismo motivo | `policyFingerprint` |
| la página (`web/verify/`) | junto al veredicto: «Verificado con la política de huella `9c2dbd81 …`: compárala con la de tu contrato.» También cuando el recibo no vale. Y un campo **«huella esperada»**, que también se rellena desde el fragmento `#huella=<hex>` del enlace: «coincide» / «NO coincide» bien visible. Sin `localStorage`: no guarda nada | — |

- **La huella sale siempre de la JCS del árbol JSON que validó el lector estricto**, guardada al
  leer la política (aceptación, decisión 4), en los tres verificadores; **nunca** de volver a
  serializar el modelo interno —claves ya decodificadas, testigos parseados—, donde cualquier
  diferencia entre implementaciones daría huellas distintas. `parsePolicyText(texto)` /
  `Policy::fromText($texto)` / `internal/policy` guardan esa JCS junto a la política leída, y
  `verifyReceipt(recibo, política)` y `Verifier::verify` la toman de ahí. Una política que entra
  como objeto (`validatePolicy(objeto)`, `Policy::fromArray`) toma la JCS del árbol recibido, una
  vez validado: un objeto ya perdió los repetidos y los escapes, así que su huella responde por
  ese árbol, no por un texto que nadie vio. La política que **propone** `sync` la construye Núcleo:
  su huella es la del documento que imprime, pasado por el mismo lector estricto.
- **Los campos de `--json` son aditivos** (CLI-JSON: el consumidor ignora lo que no conoce).
  Ninguno de los vectores de `testdata/vectors/cli-json/` es de `sync` ni de `verify-receipt`, así
  que no cambia ninguno. Los resultados de los SDK ganan un campo; el contrato
  (`sdk/ts/test/contract.test.ts`) se amplía con él.
- **`reconcile` también la imprime** (aceptación, decisión 3): quien reconcilia —el emisor o un
  auditor— usa la política para decidir qué supresiones cuentan (L21).
- **El motivo `policy_fingerprint_mismatch`** es el mismo en la CLI, TS y PHP. Comparar la huella
  es parte de verificar: con una huella esperada que no coincide, el recibo no vale, aunque todas
  sus firmas verifiquen con la política recibida.
- **Límite de la página, escrito:** si el atacante controla la propia página, puede hacer que diga
  «coincide». La huella protege contra el cambio de la **política**, no contra una página
  manipulada; contra eso, la página guardada en disco, o la verificación por CLI o SDK con la
  huella fijada en su configuración.

**Descartado:**
- *Solo la orden nueva, sin tocar `sync` ni `verify-receipt`.* La huella hay que verla donde se
  usa la política: el emisor en `sync`, que es donde nace la política que entrega; la contraparte
  al verificar.
- *Meter la huella en el recibo.* No dice nada —quien fabrica la política fabrica la huella del
  recibo— y cambiaría el formato del recibo.
- *Un miembro `fingerprint` dentro de la política.* Circular, y un miembro que no decide nada.

### 6. Lo que NO hace

- **No autentica el canal.** El límite de §3.2 sigue siendo un límite: la huella lo hace
  **operable** —un valor de 64 cifras en vez de un documento—, pero si la contraparte recibe la
  política y la huella por el mismo canal comprometido, comparar no le dice nada. La fila de
  GARANTIAS sigue «sin test» en lo del canal.
- **No sustituye a la política.** Con la huella no se verifica nada: hace falta la política entera,
  y la huella solo dice que es la buena.
- **Dos huellas iguales solo dicen que las políticas son iguales.** No que la política sea
  segura, ni que sus testigos sean independientes, ni que la `erasureKey` la custodie quien dice
  el contrato.
- **No dice quién es el emisor.** Identifica un documento; atar ese documento a una persona o a
  una empresa es del contrato, no de Núcleo.

### 7. El protocolo: una sección normativa, sin cambio de formato de cable

PROTOCOL gana una sección, **§3.4 Policy fingerprint**, con la regla de las decisiones 1–3: la
entrada, el prefijo, la función, la codificación, la presentación agrupada y el MUST NOT del
prefijo como sustituto. No cambia ningún byte de ningún bloque, hoja, checkpoint, recibo ni
política: es un valor **derivado**. Toda política y todo recibo válidos en 0.9-draft lo siguen
siendo y significan lo mismo.

- **Versión: 0.10-draft** (aceptación, decisión 5). Añade obligaciones nuevas (un verificador que
  muestre una huella MUST calcularla así y MUST NOT mostrarla de una política inválida), y que
  tenga nombre deja decir «implementa la huella» con una versión. *Alternativa:* quedarse en
  0.9-draft con una enmienda fechada, como la aclaración de base64 de §3.1 (2026-11-24); se
  descarta porque aquella aclaraba una regla que ya existía y esta añade una.
- **Compatibilidad.** Un binario o un SDK ≤ 0.6 no la muestra, y no hay nada más: no rechaza
  nada que antes aceptara ni al revés. Quien quiera la huella de una política y solo tenga un
  verificador viejo la calcula con la receta de la decisión 2.

### 8. Los vectores, calculados FUERA del código

En `testdata/vectors/policy-fingerprint/` (directorio nuevo; al aceptarse, con el permiso del dev
que exige todo cambio en `testdata/vectors/`), con su `generar.py` y `--check` en la compuerta,
como los de recibo y de anulación. Cada vector: `name`, `description`, `text` (la política tal
cual), `jcs` y `fingerprint`; los de una política inválida, `fingerprint: null`. El generador usa
una JCS **independiente** —la del script de la decisión 2, en python3— y el SHA-256 de
`hashlib`, comprobado contra `sha256sum` en el propio generador; nunca `internal/jcs` ni los SDK.

1. **Una por cada política válida** de `testdata/vectors/policy/` (22 hoy), con su huella. Los
   vectores de política existentes no se tocan.
2. **Invariancia**, la misma huella con otros bytes: las seis de `valida-minima` de arriba y
   `valida-retirada-una`/`valida-retirada-sangrada`; y nuevas: un `origin` con `\u0061` por `a`,
   `\/` por `/`, un nombre de testigo con un escape de un carácter fuera del BMP, y **dos testigos
   cuyo orden por unidades UTF-16 difiere del orden por punto de código** (U+1F600 y U+FF61: en
   UTF-16, `\ud83d…` va antes que `\uff61`). Ese último caza una JCS que ordena como Python por
   defecto.
3. **Un miembro cambiado, otra huella**: `quorum` 1 → 2 (`valida-dos-testigos-quorum-1` y `-2`
   ya lo son), un nombre de testigo, un testigo más, `signerKey` presente frente a ausente,
   `erasureKey` añadida, un corte +1, una cifra de `logMLDSAKey`.
4. **La separación de dominio**: en uno, además, el `sha256sum` del fichero y el SHA-256 de la JCS
   sin prefijo, distintos de la huella.
5. **Sin huella**: una muestra de las inválidas (repetido tras escape, surrogate suelto,
   `retiredErasureKeys: {}`, miembro desconocido): el verificador da error, no una huella.
6. **El diferencial de políticas** (`internal/receipt/diferencial_politica_test.go`, 26759
   políticas mutadas) compara también la huella: TS y PHP la devuelven para cada política que
   aceptan, y tiene que ser la de Go byte a byte. Y el de recibos, que `policyFingerprint` del
   resultado coincida en los tres.

### 9. Preguntas para el dev (respondidas el 2026-12-02: ver «Aceptación»)

Se dejan como se plantearon; las respuestas cambiaron la 2 (sin `localStorage`).

1. **¿Dónde la pondría un contrato real?** En un anexo firmado del contrato de servicio, en la
   firma de los correos del emisor, impresa en la factura o en su RIDE, o publicada en su web
   bajo HTTPS. Cambia lo que dice OPERACION y el texto de la página («compárala con la de tu
   contrato» supone el anexo). Recomendación: el anexo como canal principal, y la web solo como
   ayuda, porque si el atacante controla la web controla también la política que ofrece.
2. **¿Debe la página guardar una huella esperada para comparar sola?** Pegar una vez la huella del
   contrato y que la página diga «coincide»/«NO coincide» en cada recibo. Más cómodo, y evita que
   nadie compare. Pero la página hoy no guarda nada ni usa la red, y guardar exige decidir dónde
   (`localStorage` de ese navegador) y qué pasa si alguien lo cambia. Recomendación: sí, opcional y
   local, con el texto «la huella guardada en este navegador» y un aviso visible cuando no
   coincide; y en la CLI, un `--expect-fingerprint H` en `verify-receipt` que dé código 2 si no
   coincide.
3. **¿También en `reconcile`?** Quien reconcilia —el emisor o un auditor— usa la política para
   decidir qué supresiones cuentan (L21). Recomendación: sí, como `policy_fingerprint` aditivo en
   su `--json` y una línea en texto, en el mismo sprint; no cambia nada más.

## Consecuencias

- La fila «La política tiene que llegar por un medio autenticado distinto del ledger» de
  GARANTIAS pasa a decir cómo se comprueba la política recibida (con la huella y su test), y lo
  del canal sigue «sin test». L21 gana una frase.
- Dos órdenes nuevas en la CLI y un campo aditivo en `sync`, `verify-receipt` y los resultados de
  los SDK: el próximo SDK es una versión menor.
- OPERACION explica el procedimiento de la decisión 4; el TUTORIAL, dónde mirar la huella.
- Una sección nueva en PROTOCOL (§3.4) y 0.10-draft (aceptación, decisión 5).
- Una opción nueva en la verificación —`--expect-fingerprint`, `expectedPolicyFingerprint`— con su
  motivo, `policy_fingerprint_mismatch`; y `policy_fingerprint` en `reconcile`.

## Lo que NO resuelve

- El canal autenticado (decisión 6).
- Una política que el emisor cambia sin avisar: la contraparte la verá con otra huella —que es el
  aviso—, pero si no compara, no se entera. La huella esperada (aceptación, decisión 2) es la
  forma de que compare sola.
- Una página de verificación manipulada (decisión 5, el límite de la página).

## Aceptación

ACEPTADA el 2026-12-02 por el dev (Sprint 46), con estas decisiones. Las decisiones 1 a 8 de
arriba quedan como se escribieron salvo donde estas las cambian; la 5 ya está ajustada.

1. **Canal principal: un anexo del contrato firmado con la firma electrónica del emisor**, el
   mismo certificado `.p12` con el que firma sus comprobantes para el SRI. Todo emisor de
   facturas electrónicas en Ecuador ya tiene uno, tiene validez legal y no depende de nadie más:
   es el canal autenticado que pide PROTOCOL §3.1, y ya existe. La web, la firma del correo o el
   RIDE son **solo ayuda**: los controla el mismo emisor que entrega la política, así que no
   autentican nada. OPERACION lo explica al implementarse.
2. **Huella esperada.**
   - **Página:** un campo «huella esperada», que también se rellena desde el fragmento
     `#huella=<hex>` —la contraparte guarda ese enlace una vez—; sin `localStorage`; «coincide» /
     «NO coincide» bien visible. No se guarda nada, funciona con la página guardada en disco y no
     hay duda de qué pasa si alguien cambia lo almacenado. **Límite escrito:** si el atacante
     controla la página, puede mentir; contra eso, la página guardada en disco o la CLI/SDK.
   - **CLI:** `verify-receipt --expect-fingerprint H` → código 2 si no coincide.
   - **SDK:** la opción `expectedPolicyFingerprint` en la verificación de TS y PHP. Es lo que
     protege a un ERP: fija en su configuración la huella del contrato y, si alguien le cambia la
     política, deja de verificar.
   - **El mismo motivo de rechazo en los tres:** `policy_fingerprint_mismatch`.
   - **Normalización de lo tecleado:** quitar espacios, pasar a minúsculas y exigir exactamente 64
     cifras hexadecimales; si no, error de uso. Qué cuenta como espacio lo fija la enmienda del
     2026-12-02, abajo: seis separadores, ninguno más.
3. **`reconcile`** imprime `policy_fingerprint` (aditivo) y una línea en el texto; sin
   `--expect-fingerprint` por ahora.
4. **Implementación:** la huella sale **siempre** de la JCS del árbol JSON que validó el lector
   estricto, guardada al leer la política; nunca de volver a serializar el modelo interno. En los
   tres verificadores.
5. **PROTOCOL pasa a 0.10-draft**; §3.4 normativa, con la nota «pending implementation».

### Enmienda del 2026-12-02 (Sprint 47): los separadores de una huella tecleada

Decisión del dev, antes de implementar. Al normalizar una huella tecleada se quitan **U+0020**
(espacio), **U+0009** (tabulador), **U+000A** y **U+000D** (saltos de línea) y **U+00A0** y
**U+202F** (espacios no separables), **y ningún otro carácter**; luego, minúsculas y exactamente
64 de `[0-9a-f]`. Siguen siendo error de uso los guiones, `0x`, las cifras de ancho completo, el
prefijo de 16 y cualquier otro blanco (U+2003, U+000B, U+3000…).

- **Por qué:** el canal principal es un anexo en PDF (decisión 1), y copiar de un PDF los 71
  caracteres agrupados trae un salto de línea donde se corta la línea, o espacios no separables,
  que ponen Word y muchos PDF. Un error ahí no es inseguro, pero es frustrante y acostumbra a no
  comparar. Aceptarlos no debilita nada: lo que queda tienen que ser 64 cifras hexadecimales.
- **Por qué un conjunto explícito:** «espacio en blanco» no es lo mismo en `unicode.IsSpace` de
  Go, en `\s` de JavaScript y en `\s` o `ctype_space` de PHP. Los tres verificadores quitan
  exactamente estos seis.
- `normalizacion.json` regenerado: el tabulador pasa a válido; casos nuevos con LF, CRLF, U+00A0,
  U+202F y los seis a la vez, y tres blancos fuera del conjunto que siguen siendo error.
  `fingerprint.json` no cambia un byte.

### Enmienda del 2026-12-09 (Sprint 48): una sola instantánea de la política por verificación

**Requisito de implementación**, no de formato: PROTOCOL no cambia, y toda política, huella y
recibo de antes siguen valiendo y significando lo mismo.

La huella que informa un verificador **tiene que ser la de la política con la que verificó**.
Por eso cada verificación toma **una sola instantánea** de la política —una copia validada e
inmutable—, de ella salen la verificación y la huella, y **ningún verificador vuelve a leer el
objeto del llamante** después de tomarla. Donde la verificación es asíncrona (TypeScript), la
instantánea se toma de forma síncrona, antes del primer `await`.

- **Por qué:** la decisión 4 de la aceptación fija de DÓNDE sale la huella (la JCS que guardó el
  lector), pero no impedía que el objeto cambiara por debajo. En TypeScript se rompía de dos
  formas: una `Policy` de `parsePolicyText` cambiada después seguía dando la huella del documento
  mientras se verificaba con lo cambiado (variante A), y un objeto plano compartido que se
  cambiaba de A a B mientras `verifyReceipt` esperaba daba `valid: true` con la huella de B y un
  testigo que solo está en A (variante B). En PHP la variante A también existía —las propiedades
  de `Policy` eran públicas y escribibles—. Ninguna salió en una versión publicada.
- **Cómo:** TypeScript congela en profundidad la `Policy` que devuelven `parsePolicyText` y
  `validatePolicy` antes de guardar su JCS, la interfaz pasa a `readonly`, y `verifyReceipt` toma
  la instantánea al entrar; PHP declara `readonly` las propiedades de `Policy` (PHP 8.1, que el
  SDK ya necesitaba) y `Verifier::verify` convierte la política una vez; en Go no hacía falta
  cambio: la huella y `ProofPolicy` salen del mismo `File`, y `ProofPolicy` copia los mapas.
- **Congelar no basta para la variante B:** el objeto es del llamante. Lo que la cierra es no
  volver a leerlo.
- Pruebas: GARANTIAS G71.

### Enmienda del 2026-12-10 (Sprint 49): la receta, la etiqueta sola, la huella null y el orden de la CLI

De los hallazgos de las revisiones del 2026-12-09 (`docs/revision-externa-modelo-2026-12-09-a.md` y
`-b.md`). Ninguna cambia el formato ni la huella de ninguna política: PROTOCOL no cambia.

1. **La receta «sin Núcleo» falla si falla la JCS.** La de la decisión 2,
   `{ printf '<etiqueta>\n'; <jcs>; } | sha256sum`, resumía la etiqueta sola cuando la JCS no salía, y
   terminaba con 0. La nueva, arriba en la decisión 2:
   `c=$(<jcs>) && printf 'nucleoledger.com/policy-fingerprint@v1\n%s' "$c" | sha256sum`. Con
   `nucleo policy canonical`, que valida la política entera, una política inválida no imprime nada y
   sale con 1. El script de Python sigue siendo para una política **ya válida**: falla con un miembro
   repetido o un valor que una política no tiene, pero no aplica las demás reglas de §3.2.
2. **`f05812c5c4b7a8fd0a33b89af6150015a3440fee0254488cc426369fe877af51` nunca es una huella esperada.**
   Es SHA-256 de la etiqueta sola, lo que daba la receta vieja con cualquier política inválida; ser la
   huella de una política pediría una colisión de SHA-256. Go, TypeScript, PHP y la página lo rechazan
   al normalizar, como error de uso, con un mensaje que dice que es la huella de una política vacía y
   que el cálculo que la dio falló. Está en `normalizacion.json` (`rejected_label_only` y dos casos).
   Desde el 2026-12-16 (Sprint 50), PROTOCOL §3.4 lo exige: es lo que lee quien implementa un
   verificador de fuera.
3. **Sin huella no hay «no coincide».** Con una política inválida no hay huella (decisión 1), así que no
   se comparó nada: el resultado no lleva `policy_fingerprint_mismatch`, y el recibo no vale por la
   política, con su motivo. Puede ser la política del contrato con un miembro de una versión futura del
   protocolo. Una huella esperada mal formada sigue siendo error de uso.
4. **En la CLI, el «no coincide» manda.** `verify-receipt --expect-fingerprint` con una huella distinta
   sale con 2, `policy_fingerprint_mismatch` y la huella, aunque a la política le falte también la
   `signerKey`; sin esa diferencia, la falta de `signerKey` es el error de uso de siempre (código 1).
   Así la CLI dice lo mismo que TypeScript y PHP.

Pruebas: GARANTIAS G68–G70.
