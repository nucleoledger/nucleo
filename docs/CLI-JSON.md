# El contrato de `--json`

`nucleo --json <subcomando>` escribe en **stdout** exactamente un objeto JSON,
indentado, y nada más. Todo lo que es para personas —avisos, explicaciones, el
snippet de la política— va por **stderr** o se omite. Este documento es el
contrato de ese objeto: qué campos hay, qué significan y cuáles no van a cambiar
sin aviso en el CHANGELOG.

Lo que sigue se comprobó contra la CLI del commit que lo acompaña. Los tests de
`cmd/nucleo` (`freshness_test.go`, `policy_test.go`, `stale_test.go`, `cli_test.go`)
afirman cada campo aquí descrito; si esto y el binario discrepan, es un bug.

**Este documento es NORMATIVO** desde [ADR-025](adr/ADR-025-json-como-formato-de-cable.md).
La salida `--json` es un formato de cable: la consumen el SDK de PHP, los crons y
cualquier ERP, así que recibe el mismo trato que la política (ADR-018) —gramática escrita,
consumidor estricto, vectores compartidos—:

- **Vectores**: `testdata/vectors/cli-json/`. Los `valido-*` los emite la CLI de verdad
  (`cmd/nucleo/clijson_vectors_test.go`, que además falla si la salida de hoy deja de
  coincidir con el vector); los `invalido-*` están escritos a mano y son lo que la CLI
  nunca produce.
- **Consumidor de referencia**: `Nucleo\Contract` en `sdk/php/src/Contract.php`, con su
  suite en `sdk/php/test/contrato.php`.
- **Quien parsea falla CERRADO**: un campo obligatorio ausente o con otro tipo es un
  error, no un valor por omisión. Un `-1` por un índice que no vino, o un `false` por una
  atestación que nadie afirmó, es cómo un binario antiguo o una salida truncada acaban
  pareciendo un sellado correcto.

## Convenciones

- **`ok`** (bool) va en todos los objetos. `true` cuando el subcomando hizo su
  trabajo. En un error, el objeto es
  `{"ok": false, "error": "...", "exit_code": N, "error_class": "..."}`
  y el código de salida del proceso es `N`: `1` uso, `2` verificación/integridad,
  `3` sincronización fallida. `reconcile` con hallazgos, o con la verificación
  exhaustiva fallida (`full_verify.ok: false`), emite su informe completo
  con `ok: false` y sale con `2`; ese informe **no es un objeto de error** y no
  trae `error` ni `exit_code` ni `error_class`, así que un consumidor tiene que
  mirar el código del PROCESO antes de buscar un objeto de error.
- **Sin JSON en stdout, el código de salida NO es del contrato.** Todo lo que la CLI
  decide lo dice con su JSON, también los errores. Si el proceso termina con un código
  distinto de 0 **sin** escribir ese JSON, es que murió antes de contestar, y su código no
  significa lo que dice esta lista. El caso real: con la memoria virtual del proceso
  limitada por debajo de ~800 MiB, el runtime de Go muere con `fatal error: out of memory
  allocating heap arena map` y sale con **2**, que aquí es «la verificación falló»
  (medido con el binario publicado de v0.2.0-alpha, `prlimit --as`). Un consumidor tiene
  que tratar «código ≠ 0 sin JSON» como un fallo del **entorno**, nunca como un veredicto.
- **`error_class`** (string) dice QUÉ CLASE de problema es, que es lo que el
  código de salida no puede decir (ADR-027). Conjunto cerrado:

  | valor | qué afirma | qué hace un programa |
  |---|---|---|
  | `usage` | lo que se pidió no se puede pedir así | no reintentar; cambiar la llamada o la entrada |
  | `transient` | se resuelve sola o con un reintento (el testigo no contesta, el ledger está tomado, el bloque no está cubierto todavía) | reintentar luego, con la misma `--idempotency-key` si hubo escritura |
  | `environment` | el despliegue está roto y lo arregla una persona (permisos, disco, un fichero que falta, un testigo cuya clave no es la de la política) | avisar a quien opera; reintentar da lo mismo |
  | `integrity` | la verificación falló: alteración, discrepancia, retroceso | incidente: no reintentar, no borrar, preservar |

  Es **ortogonal al código**: un `1` puede ser `usage` o `transient` —pedir el
  recibo de un bloque que ningún testigo cubrió no tiene nada de malo, solo es
  pronto—, y un `3` puede ser `transient` (no se llega al testigo) o
  `environment` (se llega y su clave no es la de la política, que no se arregla
  reintentando). El `2` es siempre `integrity`.

  Quien parsea lo lee como **opcional**: un binario anterior a septiembre de 2026
  no lo trae, y entonces se deduce del código (`1 → usage`, `2 → integrity`,
  `3 → transient`), que es el comportamiento de siempre. Si está y no es una de
  las cuatro cadenas, es un error de contrato: un valor que no se entiende no se
  interpreta a la baja.

  **No sale en la salida para personas**, a propósito: ahí el mensaje ya dice qué
  hacer, en español.
- **Los avisos de frescura salen por stderr también con `--json`.** Es deliberado:
  un cron con stdout a un fichero y stderr al correo hace sonar la alarma sin
  programar nada. El mismo veredicto está en `freshness` para quien parsea.
- **Claves en hex minúscula**, 64 caracteres (Ed25519, 32 bytes). Hashes SHA-256
  en hex, 64 caracteres. Instantes en RFC 3339, UTC.
- **Estabilidad.** Los campos documentados aquí no se renombran ni cambian de
  tipo sin una entrada en el CHANGELOG. Pueden **añadirse** campos; quien parsea
  debe ignorar los que no conoce. Los códigos de salida no cambian.
- **Los booleanos son booleanos y los enteros enteros.** La CLI emite JSON canónico:
  nunca `"0"` por un entero ni `"true"` por un booleano, así que un consumidor estricto
  no tiene nada que tolerar. Los hashes y las claves van en hex **minúsculo** de 64
  caracteres, y un consumidor puede rechazar cualquier otra grafía.
- **Los campos que se contradicen no existen.** `attested` es exactamente
  `attestation == "verified"`, y `signer.verified` es exactamente
  `signer.state == "verified"`. Un consumidor puede —y debe— rechazar una salida donde no
  cuadren: no hay nada que interpretar ahí.

## Objetos compartidos

### `signer` — el firmante de los bloques (ADR-017)

```json
"signer": {"state": "verified", "verified": true, "pubkey": "9ad2…f004"}
```

| campo | tipo | significado |
|---|---|---|
| `state` | `"none"` \| `"unverified"` \| `"verified"` | `none`: no hay bloques. `unverified`: una sola clave firma toda la cadena (la continuidad se comprueba siempre), pero nadie aportó `signerKey` para decir cuál tenía que ser. `verified`: es la de la política. |
| `verified` | bool | `state == "verified"`. |
| `pubkey` | hex | La clave que firma la cadena (la del bloque 0). Vacía sin bloques. |

Una cadena reescrita **entera** por otra clave es autoconsistente: solo la
política la distingue. Sin `signerKey`, `unverified` es lo honesto.

### `attestation` / `attested` / `attested_size` — qué respalda la historia (ADR-016)

| campo | tipo | significado |
|---|---|---|
| `attestation` | `"none"` \| `"unverified"` \| `"verified"` | `none`: ningún checkpoint cosignado. `unverified`: hay uno con la firma del log correcta, pero no se aportó política de testigos o la cosignature no verifica bajo ella. `verified`: la cosignature verificó contra la clave del testigo de la política. |
| `attested` | bool | `attestation == "verified"`. Solo entonces hubo atajo en la apertura. |
| `attested_head` | bool | `attested` **y** la atestación cubre el último bloque. Es la pregunta que hace un monitor de verdad: ¿está respaldado lo que hay AHORA? Con el cron roto tres días, `attested` seguía siendo `true` mientras 120 bloques no los respaldaba nadie más que el disco (ensayo de operación del Sprint 10). |
| `attested_size` | entero | Bloques que cubre el checkpoint considerado. Con `unverified` es lo que el checkpoint **afirma**, no lo comprobado. |

En `seal`, `attested_head` se juzga **después** de escribir el bloque, así que es `false`
en cuanto se sella: el bloque nuevo todavía no lo ha visto ningún testigo. En la salida
humana, una atestación que no llega a la cabeza sale con `◐` y con los bloques que faltan,
no con `✔`.

### `rollback` — un testigo recuerda más historia de la que hay aquí

Presente **solo** si consta un rollback detectado; ausente lo demás del tiempo. Lo
escribe `sync` cuando un testigo dice haber cosignado un árbol mayor que el local, y lo
borra `sync` cuando una sincronización vuelve a cuadrar. Ninguna otra cosa lo apaga.

| campo | tipo |
|---|---|
| `at` | RFC 3339 — cuándo se detectó |
| `local_size` | entero — bloques que había en disco entonces |
| `witness_size` | entero — bloques que el testigo dijo haber cosignado |
| `witness` | string — quién lo dijo |

Aparece en `status`, `verify`, `seal` y `reconcile`. **`verify` sale con `2`** mientras
conste: un rollback registrado no dice "hace tiempo que nadie lo ve", dice "esto no es la
historia que un tercero atestiguó". `status` y `seal` siguen saliendo con `0` —informar y
sellar es lo que se les pidió— pero lo dicen por stderr en cada invocación.

Existe por el ensayo de operación del Sprint 10: se restauró un respaldo de hacía una
semana, `sync` lo cazó con código 2… y el siguiente `status` decía "✔ historia atestiguada
hasta 1322 de 1322 bloques". El primer sitio donde mira quien acaba de restaurar decía que
todo estaba bien.

### `alert` — la alarma de frescura, guardada en el ledger (ADR-028)

La llevan `seal` (también el reintento idempotente), `status`, `verify`, `reconcile`,
`sync` y `alert status`. Y la llevan también **dos objetos de error**: el de un `sync` que
no llega al testigo y el de un `seal --fail-on-stale` que se niega a sellar, que son
justo los dos momentos en que más importa.

| campo | tipo |
|---|---|
| `state` | `"none"`, `"open"` o `"acked"`. Conjunto cerrado: un valor desconocido es un error de contrato |
| `new` | bool — `true` solo en el comando que abrió la alarma |
| `persisted` | bool — `false` si la alarma se vio pero no se pudo escribir en el ledger (lo dice también stderr). Con `false`, el siguiente comando no la encontrará |
| `stale_since` | RFC 3339 — desde cuándo está vieja: la última atestación que cuenta más el umbral, o el momento en que se observó si no hubo ninguna. Solo si `state` no es `none` |
| `alert_emitted_at` | RFC 3339 — cuándo la registró Núcleo por primera vez. Ídem |
| `threshold_hours` | número — el umbral con el que se abrió. Ídem |
| `reason` | `"age"`, `"never_attested"` o `"no_attestation_under_policy"`. Ídem |
| `alert_acked_at` | RFC 3339 — cuándo se reconoció con `alert ack`. Solo si `state` es `acked` |
| `acked_by` | string — quién, si lo dijo con `--by`. Solo si se dio |

La alarma se **abre** cuando un comando observa la atestación vieja, se **reconoce** con
`nucleo alert ack` —que no la cierra— y se **cierra sola** cuando un comando vuelve a
observar la atestación fresca, en la práctica tras un `sync` que sale bien. El episodio
siguiente es una alarma nueva, sin reconocer.

Un integrador que parsea esto lo lee como **opcional**: un binario anterior a septiembre
de 2026 no lo trae. Y no es un control de seguridad: vive en `log_state`, que es mutable
por diseño; lo que impide que mienta sobre el presente es que cada comando la recalcula.

### `erasure_alert` — las supresiones sin reconocer (ADR-031, enmienda; ADR-032)

La llevan los mismos comandos que `alert`, más `erase`, y los mismos dos objetos de error.

| campo | tipo |
|---|---|
| `state` | `"none"` u `"open"`. Conjunto cerrado. `"open"` si y solo si `open` no está vacío: un objeto que se contradice es un error de contrato |
| `persisted` | bool — `false` si no se pudo leer el ledger (lo dice stderr): entonces no se sabe si hay alguna |
| `open` | array —**siempre array**— de `{index, hash, erased_at, erased_payload_hash, blocks}`: el bloque del evento `nucleo.erasure.v1`, su hash, su tiempo declarado, y —si está el detalle que `erase` guarda en la misma transacción— el contenido suprimido y los bloques que lo sellaron. Sin ese detalle, los dos últimos no salen |

Se deduce de la cadena: cada evento sin su reconocimiento está abierto, y borrar el
reconocimiento lo reabre. Se abre por **todo** evento, autorizado o no: la alarma avisa, no
decide. Si una supresión cuenta lo dice `reconcile` con la política (ADR-032). Solo lo cierra `nucleo alert ack`. Un integrador lo lee como
**opcional**: un binario anterior a v0.4.0-alpha no lo trae.

### `freshness` — hace cuánto vio un tercero esta historia

```json
"freshness": {
  "stale": false, "threshold_hours": 72, "attested_ever": true, "policy": true,
  "verified": true, "source": "attestation",
  "attested_at": "2026-09-12T18:20:07Z", "attested_size": 3,
  "witness": "witness.nucleoledger.com/w1", "age_hours": 0.02
}
```

| campo | tipo | significado |
|---|---|---|
| `stale` | bool | La última atestación es más vieja que el umbral, o nunca hubo. `false` en un ledger vacío. |
| `threshold_hours` | número | `--stale-after`, por omisión 72. |
| `attested_ever` | bool | `true` **solo** si la fecha sale de una atestación verificada (`source: "attestation"`). Hasta el Sprint 7e también era `true` con el registro local, y un INSERT forjado lo ponía a `true` (tercera auditoría, BAJO #9). Para saber si hay *alguna* fecha, mira `source != "none"`. |
| `verified` | bool | **De dónde sale la fecha.** `true`: de la cosignature que la apertura acaba de verificar bajo la política. `false`: del registro local que dejó el último `sync` en `log_state` — lo escribe quien tenga la base, y la segunda auditoría adversarial lo escribió con un testigo inventado. |
| `source` | `"attestation"` \| `"local_record"` \| `"none"` | Lo mismo, con nombre. Con `policy: true` solo puede ser `"attestation"` o `"none"`. |
| `policy` | bool | Se abrió con política (`--policy-file` o banderas sueltas). Con política, el registro local **nunca** alimenta la frescura. |
| `attested_at` | RFC 3339 | El instante que afirmó el testigo (nunca el reloj local). Es el del **último contacto** verificado: la cosignature más reciente que verifica bajo la política y cubre el árbol actual. |
| `first_attested_at` | RFC 3339 | Solo cuando difiere de `attested_at`: **desde cuándo consta** la historia, el instante de la primera cosignature del checkpoint guardado. Con el log parado y el cron vivo, `attested_at` avanza y este no. Son dos preguntas distintas (H6 de la cuarta auditoría). |
| `attested_size` | entero | Bloques cubiertos por esa atestación. |
| `witness` | string | Testigo(s) de esa atestación, separados por `", "` si son varios. |
| `age_hours` | número | `ahora − attested_at`; `0` si está en el futuro. |
| `recorded_at` | RFC 3339 | Solo con `source: "local_record"`: cuándo se escribió el registro, según el reloj local. |
| `clock_skew` | bool | Presente y `true` si `attested_at` está en el futuro: un reloj mal puesto, no un ataque. |

La frescura mide el **último contacto verificado**, que no es lo mismo que "la última vez
que un tercero vio esta historia": mientras el log no crezca, una respuesta reproducida
por la red trae una cosignature real y vieja, y esa es la fecha que se ve (H2 de la cuarta
auditoría; `sync` avisa y publica `replay_suspect` cuando lo que recibe ya nace viejo).
El umbral de ese aviso **no** es el de frescura: un testigo vivo firma en el momento, así
que lo que vuelve de un POST tiene segundos, y lo único que justifica una diferencia es el
desfase de reloj entre las dos máquinas. Son **15 minutos**, o el umbral de frescura si
`--stale-after` lo deja más corto.
Lo que la fecha afirma con certeza es que un testigo firmó ESA raíz en ESE instante. El
tiempo demostrable de un recibo sigue siendo el **mínimo** de las cosignatures, que es la
mejor prueba de antigüedad. Un log parado
con el cron vivo tiene las dos fechas separadas, y el JSON las publica por separado.

**La frescura está subordinada a la atestación.** Un cron que mire `stale`
sin mirar `verified` se está fiando de este disco.

> **Enmendado el 2026-09-13 tras la tercera auditoría adversarial.** Este párrafo
> terminaba con *"Con `--policy-file` la fecha sale de la cosignature y el registro
> local ni se lee."* **No era verdad.** Solo lo era cuando la atestación verificaba:
> si no —checkpoints borrados, o cosignatures que la política no acepta—, la
> frescura caía al registro local aunque se hubiera aportado la política, y la
> auditoría borró los checkpoints, insertó un registro fresco y silenció la alarma
> de `status`, `seal` y `verify`. Desde el Sprint 7e, **con política, o la fecha
> sale de una atestación que verifica bajo ella, o no hay fecha**: `stale: true`,
> `source: "none"`, `policy: true` y aviso por stderr.

### `policy` — la política lista para guardar (ADR-017 c)

El mismo formato que consumen `--policy-file`, el SDK de TypeScript y la
página web:

```json
"policy": {
  "origin": "nucleoledger.com/mi-empresa",
  "logKey": "9ad2…f004",
  "signerKey": "5e1c…a2b7",
  "logMLDSAKey": "a3f0…(2624 hex)…07c1",
  "witnesses": {"witness.nucleoledger.com/w1": "2f7a…9c31"},
  "quorum": 1
}
```

Con `--policy-file`, es la política del fichero **entera**: también `erasureKey`,
`retiredErasureKeys` y `logMLDSAKey` si el fichero los trae (PROTOCOL 0.8-draft §3.2).

**`logMLDSAKey` va siempre** (desde v0.5; ADR-034, decisión 9): la clave pública ML-DSA-44 del
log, 2624 caracteres hexadecimales en minúsculas, sacada de la identidad que `sync` acaba de
abrir con el vault. Si el fichero no la traía, se completa con ella, como `signerKey`; y la
salida para personas, que con `--policy-file` no repite la política, da la línea que hay que
añadirle. Una política con `logMLDSAKey` solo la leen los verificadores que implementan
PROTOCOL 0.8-draft: un SDK 0.4 la rechaza como miembro desconocido.

## Por subcomando

### `init`

Con `--json` hay que pasar `--assume-confirmed` explícitamente: no hay terminal en
la que teclear la palabra de la tarjeta, y hasta el Sprint 7e `--json` se saltaba la
confirmación en silencio. Sin la bandera, error de uso antes de crear nada.

| campo | tipo |
|---|---|
| `origin`, `dir` | string |
| `tenant_pubkey`, `log_pubkey` | hex |
| `shares` | array de mnemónicos SLIP-0039 (**secretos**: no van a un log) |
| `threshold` | entero |
| `kdf` | `{profile, memory_mib, iterations, parallelism}` |

### `status`

| campo | tipo |
|---|---|
| `dir`, `origin` | string |
| `leaf_rule` | `"leaf/v1"` \| `"leaf/v2"` (PROTOCOL §2.1) |
| `log_pubkey` | hex — la clave del log que **declara el fichero**; compárala con tu política, no la copies de aquí |
| `signer_pubkey` | hex — la del firmante de bloques (de la cadena si hay bloques, de `vault_meta` si no) |
| `tree_size` | entero |
| `root` | hex — raíz de Merkle actual |
| `attestation`, `attested`, `attested_size` | ver arriba |
| `signer` | objeto, ver arriba |
| `freshness` | objeto, ver arriba |

### `verify`

Como `status` menos la identidad, más `mode`: `"apertura"` (verificación de la
apertura, con atajo solo si `attested`) o `"exhaustiva"` (`--full`: todas las
firmas recomputadas). Campos: `mode`, `tree_size`, `attestation`, `attested`,
`attested_size`, `signer`, `freshness`. Sale con `2` si la integridad falla; la
frescura **no** cambia el código.

### `seal`

| campo | tipo |
|---|---|
| `index` | entero — el bloque recién sellado |
| `hash` | hex — hash del bloque |
| `payload_hash` | hex — SHA-256 del contenido |
| `encrypted` | bool — `false` con `--no-encrypt` (solo queda el hash) |
| `idempotent` | bool — `true` solo cuando `seal` **no escribió nada** porque la clave de idempotencia ya estaba (ADR-020 §D) |
| `idempotency_key` | string — solo si se pasó `--idempotency-key` |
| `duplicate_of` | lista de enteros — bloques que ya sellaban ESTE contenido. Ausente si no hay ninguno |
| `profile`, `metadata`, `commitments` | solo con perfil (`sri.factura.v1`, `sas.acta.v1`) |
| `attestation`, `attested`, `attested_size`, `signer`, `freshness` | **el estado de la historia sobre la que se acaba de escribir**, con la misma semántica que `status`. El bloque recién sellado **no** está cubierto por la atestación: lo cubrirá el próximo `sync`. |
| `alert` | objeto, ver arriba |

`seal` sella **siempre** por omisión, también con la atestación vieja: un registro que no
se sella se pierde, y una atestación atrasada se recupera en el siguiente `sync`
(ADR-028 §A). Con **`--fail-on-stale`**, en cambio, si la atestación está vieja no escribe
nada y sale con un objeto de error con `exit_code: 3`, `error_class: "transient"` y el
objeto `alert`: es para quien tiene una cola y puede reintentar, con la misma
`--idempotency-key`, después de un `sync`.

Sellar el mismo contenido dos veces produce un **bloque nuevo**: el ledger registra
hechos de sellado, no documentos (ADR-020 §A). `duplicate_of` es lo que permite verlo
sin adivinar. Para que un reintento no duplique nada está `--idempotency-key`: con la
misma clave y el mismo documento, la salida es la del sellado original con
`"idempotent": true`, y el ledger no crece; con la misma clave y otro documento, es
error de uso. Un reintento idempotente trae **los mismos campos** que un sellado normal,
`freshness` incluida: el integrador no tiene dos formas que distinguir.

> **Enmendado el 2026-09-17.** Esta tabla decía `--clear`, una bandera que no existe;
> la de `seal` es `--no-encrypt`.

### `receipt`

| campo | tipo |
|---|---|
| `block` | entero |
| `recipient` | string — a quién se entrega (etiqueta; no prueba entrega, ADR-015) |
| `bytes` | entero |
| `receipt` | string — el recibo entero, tal cual se escribió |
| `out` | string — ruta escrita, o vacío |
| `cosigners` | array de nombres de testigo cuya cosignature verificó |
| `provable_time` | RFC 3339 — tiempo demostrable (ADR-002), o vacío si no hay cosignature aceptada |
| `log_mldsa` | string (desde v0.5) — la firma ML-DSA-44 del log en la autoverificación: siempre `"verified"`, porque `receipt` la comprueba con la clave de la identidad que acaba de abrir (ADR-034, decisión 8); si no verifica, o el checkpoint no la trae, no se emite el recibo |

Con `--policy-file`, `receipt` —como `seal`, `sync` y `erase`, las órdenes que abren la
identidad— exige que su `logMLDSAKey`, si la trae, sea la clave ML-DSA-44 de la identidad; si
no lo es, error de uso (código 1). Las órdenes que no abren la identidad no la cotejan
(PROTOCOL 0.8-draft §3.2).

### `verify-receipt`

Verifica un recibo **ajeno**, offline (ADR-034, decisión 8): `nucleo verify-receipt --receipt F
--policy-file P [--json]`. No abre ningún ledger, no pide passphrase y no usa la red: `--dir`
no se usa. Es el sitio donde una contraparte comprueba la firma post-cuántica del log: con
`logMLDSAKey` en la política, `logMLDSA` es `"verified"` o el recibo no vale.

Sale con `0` si el recibo vale y con `2` si no —y entonces stdout sigue siendo **un solo
objeto**, este, no el de error—. Con `1`, el objeto de error de siempre: falta `--receipt` o
`--policy-file`, un fichero no se puede leer, la política no es válida o no trae `signerKey`.

Los nombres son los del resultado de los SDK (`@nucleoledger/verify`, PHP), no los del resto
de este documento:

| campo | tipo |
|---|---|
| `ok`, `valid` | bool — los dos iguales: el recibo vale con esta política |
| `reasons` | array de strings — vacío si vale; si no, **un** motivo, en una frase para quien no es criptógrafo (texto para personas: no es un conjunto cerrado) |
| `error` | string — solo si no vale: el detalle técnico |
| `logMLDSA` | `"verified"`, `"present-unverified"` o `"absent"` (PROTOCOL 0.8-draft §3.3); `null` si no vale. `"present-unverified"`: hay una línea a nombre del log con forma de ML-DSA-44 y la política no fija su clave. Nunca `"verified"` sin haberla verificado |
| `declaredTime` | string — el `timestamp` del header, literal: lo puso el emisor, no prueba nada; `null` si no vale |
| `provableTime` | RFC 3339 — el tiempo demostrable (ADR-002), o `null` sin cosignature aceptada o si no vale |
| `blockIndex` | entero, o `null` si no vale |
| `recipient` | string, o `null` si no vale — lo firma el emisor; no prueba la entrega (ADR-015) |
| `signerPubKey` | hex, o `null` si no vale |
| `cosigners`, `ignoredSignatures` | arrays —**siempre arrays**— de nombres: testigos que verificaron, y firmas de claves que la política no conoce |
| `logAdditionalSignatures` | entero — líneas a nombre del log con forma de ML-DSA-44, verificadas o no |
| `checkpoint` | `{origin, size, rootHash}` (`size` entero, `rootHash` hex), o `null` si no vale |
| `policyFingerprint` | string (desde 0.7; ADR-036) — la huella de la política con la que se verificó, 64 hexadecimales, **valga o no el recibo** |
| `expectedPolicyFingerprint` | string o `null` (desde 0.7) — la de `--expect-fingerprint`, ya normalizada; `null` sin la bandera |

**`--expect-fingerprint H`** (desde 0.7; ADR-036, PROTOCOL 0.10-draft §3.4): la huella de la
política que dice el contrato. Se normaliza antes de nada —se quitan U+0020, U+0009, U+000A,
U+000D, U+00A0 y U+202F, A–F pasan a minúsculas, y tienen que quedar 64 de `[0-9a-f]`—; mal
formada es un error de uso, código `1` y el objeto de error. Si no coincide con la de la
política, el recibo **no vale** aunque sus firmas verifiquen con ella: `valid: false`, código
`2`, y `reasons` empieza por el literal **`policy_fingerprint_mismatch`** —el único motivo que
es un literal fijo para máquinas, y el mismo en `@nucleoledger/verify` y en el SDK de PHP—,
seguido del motivo del recibo si además no verifica. En ese caso los campos del recibo van a
`null`, como con cualquier recibo que no vale, y `policyFingerprint` y
`expectedPolicyFingerprint` dicen las dos huellas.

### `policy fingerprint` · `policy canonical`

La huella de una política (desde 0.7; ADR-036, PROTOCOL 0.10-draft §3.4): `nucleo policy
fingerprint --policy-file P [--json]` y `nucleo policy canonical --policy-file P`. Como
`verify-receipt`, no abren ningún ledger, no piden passphrase y no usan la red. Una política
inválida no tiene huella: el objeto de error de siempre y código `1`.

| orden | `--json` | texto |
|---|---|---|
| `policy fingerprint` | `{"ok": true, "policy_fingerprint": "<64 hex>"}` | `huella de la política: xxxxxxxx xxxxxxxx …` —ocho grupos de ocho— y dos líneas que dicen con qué compararla |
| `policy canonical` | `{"ok": true, "canonical": "<la JCS>"}` | los bytes de `JCS(política)` **tal cual, sin salto de línea**: lo que se resume tras la etiqueta, para la receta de ADR-036 (`c=$(nucleo policy canonical --policy-file P) && printf 'nucleoledger.com/policy-fingerprint@v1\n%s' "$c" \| sha256sum`, que falla si la política no es válida en vez de resumir la etiqueta sola) |

### `erase`

Suprime el contenido de un bloque (ADR-031). Exige `--policy-file` con una política que
traiga `erasureKey` —el ledger se abre con ella, y una política de otro log falla como en
cualquier comando que abre con política— y `--authorization` con la autorización de la clave
de supresión (ADR-032), que comprueba **antes** de tocar nada y cuyo `through` tiene que ser
exactamente el último bloque con ese contenido. Una política sin `erasureKey`, una autorización
que falta o que no verifica y un `through` que no es el último son errores de uso
(`error_class: "usage"`, código 1), y no se borra nada; el de la autorización que falta lleva en `error` la orden exacta que tiene
que ejecutar la custodia, con la ruta entrecomillada para la consola de esta plataforma: una
shell POSIX o, en Windows, PowerShell (comillas simples; `cmd.exe` no se promete). Abre el
vault con la passphrase, como `seal` (`--passphrase-file` en un cron). En `--json` exige además
`--assume-confirmed`, que salta la confirmación tecleada del hash. Pedir otra vez un contenido
ya suprimido con autorización no necesita otra: contesta `already_erased`. Si el contenido ya no
está pero el evento que había no lleva autorización válida, sella uno que sí la lleve
(`already_erased: false`) sin nada que borrar.

| campo | tipo |
|---|---|
| `erased_payload_hash` | hex — el contenido suprimido |
| `blocks` | array de enteros — todos los bloques que sellaron ese contenido; la copia cifrada era la misma |
| `already_erased` | bool — `true` si ya estaba suprimido: no se ha sellado nada |
| `index`, `hash` | el bloque del evento `nucleo.erasure.v1` (el nuevo, o el que ya había) |
| `wal_purged` | bool — `false` si otro proceso leía el ledger y el WAL no se pudo vaciar: una copia del contenido puede seguir ahí; repetir la orden lo reintenta |
| `freshness`, `attestation`, `attested`, `attested_head`, `attested_size`, `signer`, `alert`, `rollback` | como en `seal`, solo cuando se ha sellado el evento |
| `regularizes` | array de `{index, reason}` (desde v0.5) — **solo** cuando el evento sellado regulariza supresiones **no autorizadas** del mismo contenido: el bloque de cada evento no autorizado y por qué no lo estaba (texto para personas). Sin ninguna, el campo no sale y la salida es la de antes, byte a byte. **Regularizar es ratificar** ese borrado (ADR-033, decisión 4): `erase` lo avisa **antes** de sellar —en la confirmación tecleada, o por stderr con `--assume-confirmed`, también con `--json`— con «esto REGULARIZA la supresión no autorizada del evento N (motivo); regularizar es ratificar ese borrado: hazlo solo si la supresión estaba pedida de verdad.», y lo repite en la salida para personas |
| `erasure_alert` | ver arriba: tras una supresión, abierta con ella dentro |

### `void`

Anula una emisión (ADR-035, PROTOCOL 0.9-draft §5.2): sella un evento `nucleo.void.v1` que
apunta al bloque por su índice y su `payload_hash`, y deja la emisión intacta. `--block N` es el
camino principal —el ERP ya guarda el índice de cada factura, porque `reconcile --source` lo
exige—; `--payload F` busca el bloque por el SHA-256 de los bytes del fichero. Abre el vault con
la passphrase, como `seal` (`--passphrase-file` en un cron): sin tarjetas y sin la clave de
supresión. Son errores de uso (`error_class: "usage"`, código 1), sin sellar nada: un bloque
`nucleo.*`, un índice que no existe, un `--tenant` que no es el del bloque, `--block` y
`--payload` a la vez o ninguno, un `--payload` que ningún bloque selló y uno que sellaron
varios —el `error` lista los candidatos y pide `--block`—. Si el bloque ya tiene una anulación
válida, contesta `already_voided: true` con código 0 y no sella otra (R6). Vector:
`testdata/vectors/cli-json/valido-void.json`.

| campo | tipo |
|---|---|
| `voided_index` | entero — el bloque anulado |
| `voided_payload_hash` | hex — su `payload_hash` |
| `already_voided` | bool — `true` si ya estaba anulado: no se ha sellado nada |
| `index`, `hash` | el bloque del evento `nucleo.void.v1` (el nuevo, o la primera anulación válida que ya había) |
| `freshness`, `attestation`, `attested`, `attested_head`, `attested_size`, `signer`, `alert`, `erasure_alert`, `rollback` | como en `seal`, solo cuando se ha sellado el evento |

### `reconcile`

El informe de `internal/reconcile` más el estado de la historia:

| campo | tipo |
|---|---|
| `tree_size`, `checked`, `verified` | enteros — bloques, registros comparados, coincidentes |
| `findings` | array —**siempre array**, vacío cuando el cotejo cuadra— de `{status, index, sealed_hash, current_hash, sealed_at, tenant, type, reason, rule, first_void}`; `status` es `"discrepancia"` (el vivo cambió), `"faltante"` (el vivo ya no lo tiene), `"no sellado"` (el vivo tiene algo que el ledger no), `"anulación inválida"`, `"anulación repetida"`, `"evento de Núcleo desconocido"` (abajo) o `"supresión no autorizada"` (un evento `nucleo.erasure.v1` sin una autorización que verifique con la `erasureKey` de la política, o con una de sus `retiredErasureKeys` cuyo corte sea ≥ el índice del evento —ADR-032, ADR-033—, y que ningún evento posterior regulariza: sin `--policy-file` —las banderas sueltas del testigo no traen esa clave—, o con una política sin `erasureKey`, lo son todos; el bloque que decía suprimir sale además como `"faltante"`). En ese último estado, `index` y `sealed_hash` son los del **evento**, y `reason` —que solo va en él y en los de anulación— dice por qué no cuenta, en texto para personas: no es un conjunto cerrado. `sealed_at` es el tiempo **declarado** del bloque. **Desde 0.9-draft (ADR-035)**: `"anulación inválida"` es un evento `nucleo.void.v1` que incumple una de las reglas R1–R5 de PROTOCOL §5.2, y `"anulación repetida"` uno que incumple solo R6 (la emisión ya tenía una anulación válida); en los dos, `index` es el del **evento**, `rule` la regla —la primera que falla, en el orden R1…R6— y `reason` su motivo, y en la repetida `first_void` es el índice de la primera anulación válida. `"evento de Núcleo desconocido"` es un bloque con un tipo bajo `nucleo.` que esta versión no implementa: no se ignora ni se llama `"faltante"`. Ningún bloque `nucleo.*` es `"faltante"` |
| `voided` | array —**siempre array**, vacío si no hay ninguna, desde 0.9-draft (ADR-035, ajuste A1)— de `{index, sealed_hash, sealed_at, voided_by, voided_at}`: bloques anulados por un evento `nucleo.void.v1` **válido**. **No son hallazgos y no disculpan ninguno**: el bloque anulado se coteja como cualquier otro —`"faltante"` si el sistema vivo ya no lo tiene, `"discrepancia"` si cambió—, y una anulación válida no cambia `ok` ni el código de salida. `voided_by` es el bloque de la primera anulación válida y `voided_at` su tiempo declarado. Es la **declaración del emisor**, no el estado del SRI (GARANTIAS L24) |
| `erased` | array —**siempre array**— de `{index, sealed_hash, sealed_at, erased_by, erased_at, authorized_by, erasure_key, cutoff}`: bloques que el sistema vivo no tiene porque su contenido se **suprimió** con autorización (ADR-031, ADR-032). **No son hallazgos** y no cambian `ok` ni el código de salida; `erased_by` es el bloque del evento `nucleo.erasure.v1`, y `erased_at` su tiempo declarado. Qué clave autorizó ese evento (ADR-033 §C, desde v0.5): `authorized_by` es `"erasureKey"` (la actual) o `"retiredErasureKeys"` (una retirada), `erasure_key` la clave en hexadecimal, y `cutoff` —**solo** con una retirada— su corte |
| `regularized` | array —**siempre array**, vacío si no hay ninguna, desde v0.5— de `{index, sealed_hash, sealed_at, regularized_by, reason, authorized_by, erasure_key, cutoff}`: eventos de supresión **no autorizados** que un evento posterior, autorizado, del mismo contenido y cuyo `through` cubre todas las copias anteriores, **regulariza** (ADR-033, decisión 4; PROTOCOL 0.8-draft §5.1). **No son hallazgos**: no cambian `ok` ni el código de salida. Pero salen en cada reconciliación, para siempre, porque el evento sigue en la cadena. `index`, `sealed_hash` y `sealed_at` son los del evento no autorizado; `regularized_by`, el índice del evento que lo regulariza —el menor, si hay varios—; `reason`, por qué el primero no estaba autorizado (texto para personas, como el de `findings`); y `authorized_by`, `erasure_key` y `cutoff`, la clave que autorizó el segundo, como en `erased`. En texto: «⚠ supresión no autorizada en el bloque E, regularizada en el evento R (motivo)» |
| `full_verify` | `{run, ok, error}`. **`--full` vale `true` por omisión en `reconcile`**: el cotejo recomprueba todas las firmas históricas salvo que se pase `--full=false`, y entonces el campo no sale |
| `attestation`, `attested`, `attested_size`, `signer`, `freshness` | misma semántica que `status`: un cotejo que coincide sobre una historia sin atestiguar coincide con un ledger que podría estar truncado |
| `alert`, `erasure_alert` | ver arriba. La alarma de supresión se abre por todo evento, autorizado o no: el veredicto es `findings` |
| `policy_fingerprint` | string o `null` (desde 0.7; ADR-036) — la huella de la política de `--policy-file` con la que se reconcilió, 64 hexadecimales; `null` sin `--policy-file` (las banderas sueltas del testigo no son un documento). En texto, una línea «huella de la política: …» agrupada en ocho bloques. Sin `--expect-fingerprint` por ahora |
| `ok` | `true` sin hallazgos (y `full_verify.ok` si se pidió); con `false` el código de salida es `2`, y stdout sigue siendo **un solo objeto**, el informe, también cuando lo único que falla es `full_verify` (hasta el Sprint 20a, ese caso añadía detrás un objeto de error: H1 de la revisión del 2026-10-11) |

Con la política de **otro** log —`--policy-file` con otro `origin`— el ledger no llega a
abrirse y no hay informe: sale el objeto de error, uno solo, con `error_class: "integrity"` y
código `2` (`cmd/nucleo/reconcile_json_test.go#TestReconcileJSONConPoliticaDeOtroOrigin`).

### `sync`

| campo | tipo |
|---|---|
| `origin` | string |
| `local_size`, `witness_size` | enteros — bloques aquí y bloques que el testigo había cosignado |
| `attested` | bool — la cosignature del testigo verificó |
| `attested_at` | RFC 3339 — el instante que afirmó el testigo |
| `replay_suspect` | bool — la cosignature recibida ya nacía vieja (ver `freshness` arriba) |
| `first_time` | bool — era el primer checkpoint de este log para ese testigo |
| `policy` | objeto, ver arriba — lo que hace falta para volver a abrir con todo verificado |
| `erasure_rotation` | objeto o `null` (desde v0.5; ADR-033, decisión 3) — el fragmento que la política nueva tiene que llevar si se rota la clave de supresión: `{"retiredErasureKeys": {…}, "attested_size": N}`. Solo con `--policy-file` cuya política trae `erasureKey` y con `attested: true`; si no, `null`. `retiredErasureKeys` lleva la `erasureKey` del fichero con su **corte** —el mayor índice de un evento de supresión que ella autoriza dentro del checkpoint que ese `sync` acaba de atestiguar, siempre `< attested_size`— y las claves que el fichero ya retiraba, con sus cortes. Si la clave actual no autorizó ninguno, no va; y si además el fichero no retiraba ninguna, el objeto queda **vacío**: entonces la política nueva no lleva el miembro, porque `{}` es inválido en una política (PROTOCOL §3.2) |
| `alert` | objeto, ver arriba. Un `sync` que obtiene una cosignature verificada que no nace vieja **cierra** la alarma |
| `policy_fingerprint` | string (desde 0.7; ADR-036) — la huella de la política que propone `policy`: la que va en el anexo del contrato. Sale del documento que se imprime, pasado por el lector estricto |
| `policy_file_fingerprint` | string o `null` (desde 0.7) — la huella del `--policy-file`, **solo si** la política propuesta es otra: pasa cuando el fichero no trae `signerKey` o `logMLDSAKey` y `sync` se los añade. Entonces el texto lo dice con las dos huellas y qué miembros añade; adoptar la propuesta es cambiar de política, y su huella se vuelve a confirmar. Si son la misma, o sin `--policy-file`, `null` |

Con rollback detectado: `{"ok": false, "rollback": true, "local_size": N,
"witness_size": M}` y código `2`. Sin poder llegar al testigo: error con código `3`, y
el objeto de error lleva `alert` —con el veredicto de frescura del ledger tal como
estaba—, porque es el momento exacto en que la alarma se produce.

### `alert status` · `alert ack`

`alert status` publica `{"alert": {…}, "erasure_alert": {…}, "freshness": {…}}` y, como cualquier comando que
juzga la frescura, abre o cierra la alarma según el veredicto; acepta la política igual
que `status`. Sale con `0`. Con **`--exit-code`** sale con `3` si hay una alarma
**abierta sin reconocer** —la reconocida ya tiene a alguien encima—, o alguna supresión
sin reconocer; es para quien vigila
desde un script sin parsear JSON. Ojo: con `--exit-code` y `--json` a la vez, el código 3
llega con la salida normal (`ok: true`) y **no** con un objeto de error, igual que el
informe de `reconcile` con hallazgos.

`alert ack [--by NOMBRE]` publica `{"acked": bool, "alert": {…}, "erasures_acked": N,
"erasures": […], "erasure_alert": {…}}`: reconoce a la vez las supresiones abiertas, dice
cuántas y cuáles (con la forma de `erasure_alert.open`), y publica cómo queda. `acked` es `true` solo
si este comando la reconoció: sin alarma abierta, o con una ya reconocida, no cambia
nada y sale con `0` —un script que reconoce por si acaso no tiene que distinguir el caso—.
No pide la passphrase: `log_state` no se firma.

### `help`

`{"ok": true, "usage": "<el texto de la ayuda>"}`.

### `version`

`{"ok": true, "version": "...", "commit": "...", "date": "...", "go": "go1.27.2",
"modified": bool}`. Sale con `0` y no abre ningún ledger. `version`, `commit` y `date` son
los que el release pasa con `-X` (`.goreleaser.yaml`): la versión sin la `v` del tag, el
commit **completo** y el instante del commit, en RFC 3339 UTC. En un `go build` sin `-X`
salen de la información de compilación de Go —la versión del módulo, `vcs.revision` y
`vcs.time`—, y si tampoco la hay, `version` es `"(devel)"` y `commit` y `date` van
**vacíos**: un consumidor no puede dar por hecho que traen un valor. `go` es la versión de
Go con la que se compiló, y `modified` es `true` si el árbol tenía cambios sin commitear
(`vcs.modified`), y `false` también cuando no se sabe. Los binarios publicados hasta
v0.4.0-alpha no tienen este subcomando.

### `witness key`

`{"public_key": hex, "created": bool}`.

### `erasure-key init` · `erasure-key authorize`

No abren ningún ledger (ADR-032). `erasure-key init` publica
`{"erasure_key": hex, "shares": [...], "threshold": N}`: la clave pública que va en la
política como `erasureKey`, y las tarjetas de la clave de supresión, que **son secretas**. En
`--json` exige `--assume-confirmed`, como `init`.

`erasure-key authorize --policy-file F --payload-hash H --through K` publica
`{"authorization": "nucleo-erasure-auth@v1:<through>:<firma>", "origin", "erased_payload_hash",
"through"}`, con `origin` tomado de la política. La autorización no es secreta: va a ir en el
`payload_cid` del evento (PROTOCOL §5.1). También en `--json` pide las tarjetas en una
consola —sin consola es un error de uso—, y las rechaza si no reconstruyen la `erasureKey` de
esa política. Si reconstruyen una clave de sus `retiredErasureKeys` (desde v0.5, ADR-033 §D),
el error de uso lo dice —«esa clave está retirada desde el índice N»— y no firma nada: lo
que firmara iría después del corte y no contaría. Se autoriza con las tarjetas de la clave
actual.

### `backup` / `restore`

`backup`: `{"shares": [...], "threshold": N}` (los mnemónicos son secretos).
`restore`: `{"restored": true, "vault_id": "...", "shares": N}` — `restored` solo
es `true` si la clave reconstruida desenvolvió la clave de datos de **este**
vault.
