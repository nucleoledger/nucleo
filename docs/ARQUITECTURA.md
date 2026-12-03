# Arquitectura de Núcleo — el mapa del sistema

Escrito desde el código, no desde la documentación (Sprint 16, 2026-10-10). Es el
documento del que se dibuja Núcleo entero: cada bloque `mermaid` se importa en Excalidraw
con «Mermaid to Excalidraw».

**Cómo se cita.** Entre comillas invertidas, `ruta/desde/la/raíz` o `ruta#Nombre` (función,
tipo, método `Tipo.Metodo`, constante; en PHP `Clase::metodo`). Nunca números de línea, que se
desfasan solos. `cmd/nucleo/mapa_test.go#TestElMapaNoCitaNadaQueNoExista` lee este fichero y
falla si un fichero, una función, un test o un ADR citado no existe. Los bloques Mermaid usan
nombres cortos y no se comprueban así; su sintaxis la comprueba `tools/mermaid/valida.mjs`, con
el parser del propio Mermaid, y el job `mermaid` del CI falla si un bloque no es válido.

**Lo que este documento no hace**: justificar las decisiones (eso es `docs/adr/`) ni decir qué
garantiza el sistema y qué no (eso es `docs/GARANTIAS.md`).

---

## 1. Componentes

### 1.1 El producto, en una figura

```mermaid
flowchart LR
  cli[nucleo CLI]
  ledger[(nucleo.db)]
  testigo[witness serve]
  memoria[(testigo.db)]
  ts[SDK TypeScript]
  web[verificador web]
  php[SDK PHP]
  erp[ejemplo ERP Node]
  cli --> ledger
  cli -->|sync HTTP| testigo
  testigo --> memoria
  cli -->|recibo| ts
  cli -->|recibo| php
  ts --> web
  php -->|sella con el binario| cli
  erp -->|sella con el binario| cli
  erp -->|verifica| ts
```

- **La CLI** `nucleo` (`cmd/nucleo/`): un solo binario que crea el ledger, sella, sincroniza
  con testigos, emite recibos, verifica, reconcilia, respalda y restaura, y que también **es**
  el testigo (`witness serve`). La tabla de subcomandos es `cmd/nucleo/main.go#commands`.
- **El ledger** es un fichero SQLite por despliegue, `nucleo.db` (`internal/store/`).
- **El testigo** es otro proceso de la misma CLI, con su propia base y su propia clave
  (`internal/witness/`). Atiende uno o varios logs (ADR-030).
- **Tres verificadores de recibos**, independientes entre sí: el de Go (`internal/receipt/`), el
  SDK de TypeScript (`sdk/ts/src/receipt.ts#verifyReceipt`), que empaquetado es la página
  `web/verify/` (`npm run bundle` en `sdk/ts/package.json`), y el de PHP
  (`sdk/php/src/Verifier.php#Verifier::verify`), escrito desde la especificación.
- **El sellador de PHP** (`sdk/php/src/Sealer.php#Sealer`) no reimplementa nada: ejecuta el
  binario y valida su `--json` (ADR-021).
- **El ejemplo** `examples/erp-node/`: un ERP mínimo que sella con el binario
  (`examples/erp-node/src/nucleo.js#Nucleo`) y verifica con el SDK publicado (ADR-026).
- **El kit del operador del testigo** `deploy/witness/`: unidad de systemd, Caddyfile,
  configuración de ejemplo y guía; lo valida `scripts/valida-kit-testigo.sh`.

### 1.2 Los paquetes de Go y sus imports reales

Sacado con `go list -f '{{.ImportPath}} :: {{join .Imports " "}}'` sobre `./internal/...`,
`./cmd/nucleo` y `./profiles/...`, quedándose con los imports del propio módulo:

```mermaid
flowchart TD
  cli[cmd/nucleo]
  checkpoint[checkpoint]
  commit[commit]
  erasure[erasure]
  estricto[estricto]
  identity[identity]
  jcs[jcs]
  ledger[ledger]
  logsync[logsync]
  policy[policy]
  proof[proof]
  receipt[receipt]
  reconcile[reconcile]
  store[store]
  vault[vault]
  void[void]
  witness[witness]
  ecuador[profiles/ecuador]
  cli --> checkpoint
  cli --> commit
  cli --> erasure
  cli --> identity
  cli --> ledger
  cli --> logsync
  cli --> policy
  cli --> proof
  cli --> receipt
  cli --> reconcile
  cli --> store
  cli --> vault
  cli --> void
  cli --> witness
  cli --> ecuador
  erasure --> jcs
  erasure --> ledger
  identity --> checkpoint
  identity --> vault
  ledger --> jcs
  logsync --> checkpoint
  logsync --> ledger
  logsync --> store
  logsync --> witness
  policy --> estricto
  policy --> proof
  policy --> store
  proof --> checkpoint
  proof --> ledger
  proof --> witness
  receipt --> checkpoint
  receipt --> ledger
  receipt --> proof
  reconcile --> erasure
  reconcile --> ledger
  reconcile --> store
  reconcile --> void
  store --> checkpoint
  store --> ledger
  store --> proof
  vault --> commit
  void --> erasure
  void --> jcs
  void --> ledger
  witness --> checkpoint
  witness --> estricto
  witness --> ledger
```

`internal/keys/` e `internal/integration/` no aparecen: el primero no lo importa ningún paquete
del producto (solo `cmd/nucleo-demo/` y los `cmd/nucleo-poc*/` históricos y un benchmark de
`internal/ledger/`), y el segundo solo tiene tests de extremo a extremo.

Dependencias externas, del mismo `go list`: `golang.org/x/mod/sumdb/note` (checkpoint, proof,
witness), `modernc.org/sqlite` (store, witness), `golang.org/x/crypto` —hkdf en commit; argon2 y
chacha20poly1305 en vault—, `github.com/shurlinet/go-slip39` (solo `internal/vault/backup.go`,
ADR-010) y `golang.org/x/term` (cmd/nucleo).

### 1.3 Qué hace cada paquete

| paquete | qué hace | entrada principal |
|---|---|---|
| `internal/jcs/` | canonicalización JSON RFC 8785, con los vectores oficiales | `internal/jcs/jcs.go` |
| `internal/ledger/` | cabecera de bloque, firma Ed25519 sobre su digest, encadenado, regla de hoja `leaf/v2` y Merkle RFC 6962/9162 | `internal/ledger/block.go#Seal`, `internal/ledger/merkle.go#InclusionProof` |
| `internal/checkpoint/` | notas firmadas C2SP, el `Log` que firma checkpoints sin retroceder nunca, y la firma extra ML-DSA-44 (ADR-007) | `internal/checkpoint/log.go#Log.Sign`, `internal/checkpoint/checkpoint.go#Verify` |
| `internal/store/` | el ledger en SQLite: tablas, triggers append-only, verificación al abrir (ADR-016) y escritura atómica del sellado (ADR-020) | `internal/store/store.go#Open`, `internal/store/record.go#Store.AppendRecord` |
| `internal/vault/` | passphrase → Argon2id → KEK → DEK; blobs y secretos cifrados; respaldo SLIP-0039; cambio de passphrase (ADR-029) | `internal/vault/keys.go#Unlock`, `internal/vault/rekey.go#PrepareRekey` |
| `internal/erasure/` | el evento de supresión: su tipo reservado y su contenido (ADR-031); la autorización de la clave de supresión, su `payload_cid` y la regla que decide si un evento cuenta (ADR-032) | `internal/erasure/erasure.go#Payload`, `internal/erasure/autorizacion.go#Authority.Check` |
| `internal/commit/` | compromisos HMAC-SHA-256 con subclave por tenant (ADR-003) | `internal/commit/commit.go#CommitField` |
| `internal/identity/` | las claves del firmante y del log, guardadas cifradas en el vault | `internal/identity/identity.go#Load` |
| `internal/witness/` | el testigo: cosignatures, memoria persistente, servidor y cliente HTTP de `tlog-witness`, configuración de varios logs | `internal/witness/witness.go#Witness.CosignAt` |
| `internal/logsync/` | la conversación log ↔ testigo y la detección de rollback | `internal/logsync/logsync.go#SyncWithWitness` |
| `internal/proof/` | el paquete `tlog-proof` y la verificación de la nota con quórum de testigos | `internal/proof/proof.go#VerifyNote` |
| `internal/receipt/` | el recibo: emitirlo, formatearlo, firmarlo y verificarlo | `internal/receipt/receipt.go#Issue`, `internal/receipt/format.go#Receipt.Verify` |
| `internal/reconcile/` | cotejar el sistema vivo contra lo sellado | `internal/reconcile/reconcile.go#Reconcile` |
| `internal/void/` | el evento de anulación `nucleo.void.v1`: su payload, su `payload_cid` y las reglas R1–R6 que deciden si una anulación vale (ADR-035, PROTOCOL 0.9-draft §5.2); las usan `reconcile` y `nucleo void` | `internal/void/void.go#Payload`, `internal/void/void.go#ParseCID`, `internal/void/reglas.go#Evaluate` |
| `internal/policy/` | leer la política (formato de cable, ADR-018) y su huella, de la JCS del árbol validado (ADR-036) | `internal/policy/policy.go#Parse`, `internal/policy/huella.go#Fingerprint` |
| `internal/estricto/` | el lector JSON estricto que comparten la política y la configuración del testigo | `internal/estricto/estricto.go#Leer` |
| `profiles/ecuador/` | el perfil de factura del SRI (y el acta de SAS, sin conectar a la CLI) | `profiles/ecuador/tipos.go#ParseFactura` |
| `cmd/nucleo/` | la CLI | `cmd/nucleo/main.go#commands` |

---

## 2. Flujos

En cada paso, el fichero y la función. Las abreviaturas de los diagramas: `cli` es
`cmd/nucleo`, `st` el ledger (`internal/store`), `vt` el vault, `ts` el testigo.

### 2.1 `init` — crear el vault y el ledger

`cmd/nucleo/init.go#cmdInit`:

1. Lee la passphrase (`cmd/nucleo/env.go#readPassphrase`), que se borra al salir
   (`internal/vault/vault.go#Wipe`).
2. Abre —crea— el ledger: `internal/store/store.go#Open` → `internal/store/store.go#connect`,
   que aplica el esquema (`internal/store/schema.go`).
3. Crea el vault: `internal/vault/keys.go#CreateWithProfile` —salt, DEK aleatoria, KEK por
   Argon2id con el perfil elegido, DEK envuelta— y lo guarda con `internal/store/blobs.go#Store.PutMeta`.
4. Genera las identidades (`cmd/nucleo/init.go#newIdentity` → `internal/identity/identity.go#Generate`)
   y las guarda cifradas con la DEK: `internal/identity/identity.go#Identity.Save` →
   `internal/vault/blob.go#Vault.EncryptSecret`.
5. Publica en claro las claves públicas del log y del firmante y el origin (`Store.PutMeta`).
6. Deriva la KEK (`cmd/nucleo/init.go#deriveKEKFor`), la parte en tarjetas
   (`internal/vault/backup.go#BackupKEK`, que las recombina antes de enseñarlas), las enseña
   (`cmd/nucleo/init.go#printCards`) y pide una palabra (`cmd/nucleo/init.go#confirmCard`).

```mermaid
sequenceDiagram
  participant U as usuario
  participant cli
  participant vt as vault
  participant st as ledger
  U->>cli: init --origin
  cli->>st: Open y esquema
  cli->>vt: CreateWithProfile
  vt->>st: params, id, DEK envuelta
  cli->>vt: identity.Save cifrada
  vt->>st: identity/v1
  cli->>st: claves publicas y origin
  cli->>vt: BackupKEK
  cli->>U: tarjetas y palabra a teclear
```

### 2.2 `seal` — sellar, con idempotencia y atomicidad (ADR-020)

`cmd/nucleo/seal.go#cmdSeal`:

1. Lee el documento con tope (`cmd/nucleo/limits.go#readLimited`) y, si se pide, aplica el
   perfil (`cmd/nucleo/profile.go#applyProfile`). Un tipo `nucleo.*` se rechaza: lo reserva la
   supresión (`internal/erasure/erasure.go#Reserved`, ADR-031).
2. Resuelve la política (`cmd/nucleo/policy.go#policyFlags.resolve`) y abre el ledger
   verificándolo (`cmd/nucleo/env.go#env.openStoreWith`, §2.5).
3. Abre el vault y carga la identidad (`cmd/nucleo/env.go#env.unlock`) y exige que la cadena la
   firme esta clave (`cmd/nucleo/policy.go#checkChainSigner`).
4. **Idempotencia**: con `--idempotency-key`, busca un sellado anterior
   (`cmd/nucleo/idempotency.go#leerIdem`) y, si lo hay con el mismo documento, contesta lo del
   primero sin escribir (`cmd/nucleo/reseal.go#sealIdempotente`).
5. Con `--fail-on-stale` y la atestación vieja, no sella (`cmd/nucleo/stale.go#checkStaleness`,
   ADR-028).
6. Dentro de cada intento —va en un bucle, ver el paso 8— vuelve a mirar la clave de
   idempotencia, por si quien ganó la carrera era su propio reintento, y busca los bloques que
   ya sellaron ese contenido (`internal/store/record.go#Store.BlocksWithPayload`) para nombrar
   el duplicado. Construye el bloque: `internal/ledger/block.go#NewHeader` sobre el último
   (`internal/store/blocks.go#Store.LastBlock`), comprueba el reloj
   (`cmd/nucleo/reloj.go#relojCoherente`) y lo firma (`internal/ledger/block.go#Seal`).
7. Cifra el contenido (`cmd/nucleo/reseal.go#contenidoParaSellar` →
   `internal/vault/blob.go#Vault.EncryptBlob`) y calcula los compromisos del perfil
   (`cmd/nucleo/profile.go#commitmentsDe`).
8. **Atomicidad**: bloque, blob, compromisos y registro de idempotencia, en **una**
   transacción (`internal/store/record.go#Store.AppendRecord`), que comprueba que el bloque
   encadena con el último dentro de la misma transacción. Si dos procesos sellan a la vez, el
   que pierde reintenta (`cmd/nucleo/reintento.go#sellarConReintentos`).
9. Juzga la frescura y registra la alarma si toca (`cmd/nucleo/reseal.go#sealTail`,
   `cmd/nucleo/alarma.go#registraAlarma`).

```mermaid
sequenceDiagram
  participant cli
  participant st as ledger
  participant vt as vault
  cli->>st: abrir y verificar
  cli->>vt: unlock
  cli->>st: leerIdem
  alt ya sellado con esa clave
    st-->>cli: el sellado anterior
  else nuevo
    cli->>st: LastBlock
    cli->>cli: NewHeader y Seal
    cli->>vt: EncryptBlob y compromisos
    cli->>st: AppendRecord en una transaccion
  end
  cli->>st: alarma de frescura
```

### 2.3 `sync` — pedir atestación a un testigo

`cmd/nucleo/sync.go#cmdSync`:

0. Antes de tocar la red, valida la URL del testigo (`cmd/nucleo/testigo_errores.go#validaURLDeTestigo`):
   una errata es un error de uso, no un incidente del testigo.
1. Elige el testigo: `cmd/nucleo/policy.go#policyFlags.resolveSync` (la política entera y
   `--witness-name`, o las banderas sueltas) y crea el cliente
   (`internal/witness/client.go#NewClient`).
2. Abre el ledger y el vault, como en `seal`.
3. `internal/logsync/logsync.go#SyncWithWitness` sobre `internal/logsync/adapter.go#StoreLog`:
   1. pregunta al testigo qué recuerda (`internal/logsync/logsync.go#remoteSize` →
      `internal/witness/client.go#Client.Checkpoint`, nota verificada contra su clave); si
      recuerda **más** de lo que hay en disco, es un rollback (`RollbackError`);
   2. firma el checkpoint del tamaño local (`internal/logsync/adapter.go#StoreLog.SignCheckpoint`
      → `internal/checkpoint/log.go#Log.Sign`, que antes de devolverlo deja la nota en
      `log/last-signed/v1` con `internal/store/checkpoints.go#Store.PutLastSigned`);
   3. le manda checkpoint y prueba de consistencia
      (`internal/witness/client.go#Client.AddCheckpoint`); un 409 con un tamaño mayor que el
      local también es rollback;
   4. comprueba que la cosignature cubre el estado local (`internal/logsync/logsync.go#coversLocalState`)
      y guarda la nota cosignada (`internal/logsync/adapter.go#StoreLog.RecordCosigned` →
      `internal/store/checkpoints.go#Store.PutCheckpoint`).
4. Con éxito, en este orden: si había un rollback registrado y el ledger ya lo cubre, lo borra
   (`internal/store/checkpoints.go#Store.ClearRollback`); después `Store.PutLastCosignature` y
   `Store.PutLastAttested`; y cierra la alarma si la había (`cmd/nucleo/alarma.go#cierraAlarma`).
5. Con rollback: lo deja escrito (`internal/store/checkpoints.go#Store.PutRollback`) y sale con 2.
   Con el testigo caído: explica el fallo (`cmd/nucleo/testigo_errores.go#errorDeTestigo`) y
   registra la alarma; sale con 3.

```mermaid
sequenceDiagram
  participant cli
  participant st as ledger
  participant ts as testigo
  cli->>ts: GET checkpoint recordado
  ts-->>cli: nota cosignada
  alt el testigo recuerda mas que el disco
    cli->>st: PutRollback
  else
    cli->>st: Log.Sign y PutLastSigned
    cli->>ts: add-checkpoint con prueba
    ts-->>cli: cosignature
    cli->>st: PutCheckpoint, ultima atestacion
  end
```

### 2.4 `receipt` — emitir un recibo

`cmd/nucleo/seal.go#cmdReceipt`:

1. Abre con la política y arma la del emisor (`cmd/nucleo/seal.go#issuerPolicy`).
2. **Abre el vault y carga la identidad** (`cmd/nucleo/env.go#env.unlock`): emitir un recibo
   **firma**, y la clave del firmante solo existe descifrada con la passphrase. Coteja el fichero
   de política con el ledger (`cmd/nucleo/policy.go#checkPolicyMatchesLedger`) y su
   `logMLDSAKey`, si la trae, con la identidad (`cmd/nucleo/policy.go#cotejaLogMLDSAKey`; lo
   mismo hacen `seal`, `sync` y `erase`). La política del emisor lleva la clave ML-DSA-44 de la
   identidad (`cmd/nucleo/policy.go#clavePQ`), así que la autoverificación comprueba también la
   firma post-cuántica del log (ADR-034, decisión 8).
3. `internal/receipt/receipt.go#Issue` arma el recibo: el último checkpoint cosignado
   (`internal/store/checkpoints.go#Store.LastCheckpoint`), el bloque, las hojas
   (`internal/store/blocks.go#Store.LeafData`) y el camino de inclusión
   (`internal/ledger/merkle.go#InclusionProof`); rechaza una entrada no atestiguada. Y **lo firma
   ella misma** con la clave del emisor, destinatario incluido (ADR-015):
   `internal/receipt/format.go#Sign`, sobre los bytes de `internal/receipt/format.go#SignedBytes`.
   Esos bytes incluyen el texto legible, que lleva el tiempo demostrable; por eso la nota y el
   quórum de testigos ya se verifican aquí (`internal/receipt/receipt.go#Receipt.ProvableTime`), y
   una política que no alcanza el quórum falla al emitir.
4. `internal/receipt/format.go#Format` lo serializa, ya firmado.
5. **Lo verifica entero y solo después lo escribe** (`cmd/nucleo/seal.go#entregaRecibo`, §2.5 b):
   con `--out`, en un temporal que se renombra al nombre final. Un recibo que no verifica no
   llega al disco. (Hasta el Sprint 17 se escribía antes de verificar: hallazgo ALTO de la
   revisión del 2026-10-10.)

### 2.5 `verify` y la verificación de un recibo

**a) El ledger** (`cmd/nucleo/verify.go#cmdVerify`, y la apertura de todos los comandos):

- `cmd/nucleo/env.go#env.openStoreWith` abre **sin** política (`internal/store/store.go#Open`)
  o **con** ella (`internal/store/store.go#OpenWithWitnesses`). Las dos pasan por
  `internal/store/store.go#open`, que primero comprueba la regla de hoja
  (`internal/store/integrity.go#Store.checkLeafRule`) y después llama a
  `internal/store/integrity.go#Store.VerifyIntegrity`: la cadena, la continuidad del firmante y,
  **con política**, la atestación: el checkpoint guardado tiene que verificar bajo la política
  (`internal/store/integrity.go#Store.attestationState` → `internal/proof/proof.go#VerifyNote`).
  Sin política, un checkpoint guardado es «presente, NO verificado» (ADR-016).
- `--full`: `internal/store/integrity.go#Store.VerifyFull` recomputa todas las firmas.

**b) Un recibo**: desde el Sprint 31 la CLI verifica recibos ajenos con
`cmd/nucleo/verify_receipt.go#cmdVerifyReceipt` —el `Receipt.Verify` de Go con la política del
fichero, sin ledger ni vault—; los SDK y la página son los verificadores de la contraparte. Con
`logMLDSAKey` en la política, solo el de Go comprueba la firma ML-DSA-44 del log
(`internal/proof/proof.go#VerifyNote`, PROTOCOL 0.8-draft §3.3); desde el Sprint 32, TypeScript,
PHP y la página exigen la línea de esa clave y sus 2420 bytes sin verificarla y dicen
`"present-unverified"` (opción B de ADR-034), y esa —Go rechaza una firma alterada de 2420 bytes,
ellos la aceptan— es la única divergencia que admite el diferencial
(`sdk/ts/scripts/diferencial.mjs#excepcionMLDSA`). Los tres **comprueban las mismas propiedades**, pero no con el
mismo procedimiento: el orden difiere, y el de Go se detiene en el primer fallo
(`internal/receipt/format.go#Receipt.Verify` empieza por la firma del emisor), mientras que el de
PHP acumula los motivos de rechazo y sigue (`sdk/php/src/Verifier.php#Verifier::verify` empieza por
la identidad del firmante y termina comprobando que el texto legible es el que dice la prueba).
Lo que tiene que coincidir es el **veredicto**, y eso es lo que compara el diferencial. Qué
propiedad comprueba cada uno:

| paso | Go | TypeScript | PHP |
|---|---|---|---|
| entrada | `internal/receipt/format.go#Receipt.Verify` | `sdk/ts/src/receipt.ts#verifyReceipt` | `sdk/php/src/Verifier.php#Verifier::verify` |
| firma del emisor sobre el recibo | `internal/receipt/format.go#VerifyReceiptSignature` | dentro de `verifyReceipt` | dentro de `Verifier::verify` |
| firma del bloque y hoja `leaf/v2` | `internal/receipt/receipt.go#Receipt.VerifyBlockSignature` | dentro de `verifyReceipt`, con `sdk/ts/src/crypto.ts#verifyEd25519` | dentro de `Verifier::verify` |
| nota, firmas y quórum | `internal/proof/proof.go#VerifyNote` | dentro de `verifyReceipt`, con `sdk/ts/src/note.ts#parseNote` y `sdk/ts/src/cosignature.ts#parseCosignature` | dentro de `Verifier::verify`, con `sdk/php/src/Note.php#Note` y `sdk/php/src/Cosignature.php#Cosignature` |
| línea ML-DSA-44 de la clave fijada | `internal/proof/proof.go#VerifyNote` (la verifica) | dentro de `verifyReceipt`, con `sdk/ts/src/receipt.ts#mldsaKeyId` (longitud, sin verificar) | dentro de `Verifier::verify`, con `sdk/php/src/Receipt.php#Receipt::mldsaKeyId` (longitud, sin verificar) |
| inclusión | `internal/ledger/merkle.go#VerifyInclusion` | `sdk/ts/src/merkle.ts#verifyInclusion` | `sdk/php/src/Merkle.php#Merkle::verifyInclusion` |

Que digan lo mismo lo comprueba el diferencial de tres vías (`sdk/ts/scripts/diferencial.mjs`,
con el catálogo de `internal/receipt/diferencial_test.go#TestDiferencialGeneraCatalogo`).

```mermaid
flowchart LR
  recibo[recibo] --> firma[firma del emisor]
  recibo --> bloque[firma del bloque y hoja]
  recibo --> nota[nota y cosignatures]
  recibo --> quorum[quorum de la politica]
  recibo --> inclusion[prueba de inclusion]
  firma --> veredicto[veredicto y tiempo demostrable]
  bloque --> veredicto
  nota --> veredicto
  quorum --> veredicto
  inclusion --> veredicto
```

Las propiedades, sin orden: cada verificador las recorre a su manera.

### 2.6 `reconcile` — el sistema vivo contra lo sellado

`cmd/nucleo/reconcile.go#cmdReconcile` prepara la lectura del JSONL del sistema vivo
(`cmd/nucleo/reconcile.go#jsonlSource`, que lee a medida que se le pide) y
`internal/reconcile/reconcile.go#Reconcile` carga primero los bloques
(`internal/store/blocks.go#Store.Blocks`), después recorre los registros vivos comparando el hash
de cada uno con el `payload_hash` sellado y, salvo `--full=false` —está activado por omisión—,
añade `Store.VerifyFull`. Una comparación que no se
puede hacer no es un veredicto (ADR-022).

Un bloque que el sistema vivo ya no tiene no es siempre un hallazgo: si hay un evento de
supresión **autorizado** que cubre su contenido hasta él, sale en `erased` y no en `findings`
(`internal/reconcile/reconcile.go#eventoQueSuprime`, ADR-031 §E y ADR-032 §D). Qué eventos
están autorizados lo decide `internal/reconcile/reconcile.go#clasificaEventos`: el contenido de
cada evento se busca entre los bloques anteriores por el `payload_hash` que llevaría
(`internal/erasure/erasure.go#EventPayloadHash`), y la firma de su `payload_cid` se comprueba
con la `erasureKey` de la política o con una de sus `retiredErasureKeys` cuyo corte sea ≥ el
índice del evento (`internal/erasure/autorizacion.go#Authority.Check`, ADR-033 §C), sin abrir
el vault. Es la regla de PROTOCOL §5.1. Cada entrada de `erased` dice qué clave autorizó su
evento. Un evento que no está autorizado es un hallazgo, `"supresión no autorizada"` con su
`reason`, y el bloque que decía suprimir sigue siendo faltante, salvo que un evento posterior,
autorizado, del mismo contenido y que cubra su última copia anterior lo **regularice**
(`internal/reconcile/reconcile.go#regulariza`, ADR-033, decisión 4): entonces sale en
`regularized` y no en `findings`. Las claves salen solo de `--policy-file`
(`internal/policy/policy.go#File.ErasureAuthority`): con las banderas sueltas del testigo, o con
una política sin `erasureKey` ni `retiredErasureKeys`, no hay clave y ningún evento está
autorizado. Los eventos no se cuentan como faltantes. La misma regla la usa `sync` para el
corte del fragmento de rotación (`internal/reconcile/reconcile.go#AuthorizedEvents`).

Las anulaciones (ADR-035, PROTOCOL 0.9-draft §5.2) las juzga `internal/void/reglas.go#Evaluate`,
con R1–R6 en orden: las válidas salen en `voided`, siempre como array, y no cambian nada más
—el bloque anulado se coteja como cualquier otro—; las demás son hallazgos, `"anulación
inválida"` o `"anulación repetida"`, con su `rule`. Un bloque con un tipo bajo `nucleo.` que no
es ni supresión ni anulación es `"evento de Núcleo desconocido"`
(`internal/reconcile/reconcile.go#desconocido`), y ningún bloque `nucleo.*` es faltante.

### 2.6b La anulación (ADR-035)

`cmd/nucleo/void.go#cmdVoid` toma el bloque por `--block N` —el camino principal: el ERP ya
guarda el índice— o lo busca por el SHA-256 de `--payload` (`cmd/nucleo/void.go#bloqueDelContenido`,
que falla si no hay ninguno o si hay varios). Antes de abrir el vault rechaza lo que
`reconcile` daría por inválido: un bloque `nucleo.*` (R4) o un `--tenant` que no casa (R5). Si
ya hay una anulación válida, contesta `already_voided` sin sellar: las candidatas son los
bloques con el `payload_hash` que llevaría la anulación (`internal/void/void.go#EventPayloadHash`),
y con ellas y el bloque basta para aplicar `internal/void/reglas.go#Evaluate`. Después abre el
vault con la passphrase —sin tarjetas ni clave de supresión—, comprueba el firmante y sella el
evento en una transacción, a nombre del tenant del bloque y con `payload_cid`
`nucleo-void@v1:<i>`. El contenido no se guarda: se reconstruye.

### 2.6a La supresión, en dos equipos (ADR-031, ADR-032)

Suprimir lo hacen **dos equipos** y dos personas: quien opera el **servidor**, donde están el
ledger y la passphrase, y quien custodia la **clave de supresión**, en un equipo que no es el
servidor y donde no hay ledger. Lo único que viaja entre los dos es texto que no es secreto: la
orden que hay que firmar, y la autorización firmada.

```mermaid
sequenceDiagram
  participant op as SERVIDOR quien opera
  participant srv as SERVIDOR nucleo erase
  participant st as SERVIDOR ledger
  participant cu as CUSTODIA quien custodia la clave
  participant ek as CUSTODIA nucleo erasure-key
  op->>srv: erase --block N --policy-file con erasureKey
  srv->>st: abre con la politica y lee el bloque N
  srv-->>op: sin autorizacion no borra y da la orden con origin, hash y through
  op-->>cu: la orden, que no es secreta
  cu->>ek: authorize con su copia de la politica
  cu->>ek: dos tarjetas de supresion en una consola
  ek->>ek: reconstruye la clave y exige que sea la erasureKey
  ek-->>cu: la autorizacion, una linea
  cu-->>op: la autorizacion
  op->>srv: erase --block N --authorization
  srv->>srv: VerifyCID con la erasureKey y through igual al ultimo bloque
  srv->>st: passphrase y una transaccion con el evento, el borrado y el detalle
  Note over srv,st: reconcile con la politica da el bloque por suprimido solo si la autorizacion del evento verifica
```

**En el servidor**, `cmd/nucleo/erase.go#cmdErase`:

1. Exige `--policy-file` con una política que traiga `erasureKey`; sin ella, error de uso antes
   de abrir nada. Abre el ledger con esa política (`cmd/nucleo/env.go#env.openStoreWith`), que
   coteja `origin` y la clave del log y rechaza una `erasureKey` igual a la que firma los bloques.
2. Lee el bloque y busca lo que haya guardado de su contenido —la copia cifrada y los
   compromisos— y todos los bloques que sellaron ese mismo contenido
   (`internal/store/record.go#Store.BlocksWithPayload`).
3. Si no queda nada guardado: si ya hay un evento **autorizado** que lo cubre
   (`cmd/nucleo/erase.go#eventoDeSupresion`), contesta `already_erased` sin escribir ni pedir
   autorización, y reintenta vaciar el WAL; si hay un evento posterior **sin** autorización
   válida (`cmd/nucleo/erase.go#hayEventoSinAutorizar`), sigue, para sellar uno que la lleve sin
   nada que borrar; si no hay ninguno, el contenido nunca se guardó (`--no-encrypt` sin perfil)
   y lo dice.
4. Comprueba la autorización **antes** de abrir el vault. Sin `--authorization`, no borra nada e
   imprime la orden exacta para la custodia (`cmd/nucleo/erasure_key.go#ordenAutorizar`, con la
   ruta entrecomillada para la consola de la plataforma —PowerShell en Windows—:
   `cmd/nucleo/comillas.go#argShell`). Con
   ella, la verifica con la `erasureKey` (`internal/erasure/autorizacion.go#VerifyCID`) y exige
   que su `through` sea **exactamente** el último bloque con ese contenido: si se volvió a sellar
   después de autorizarlo, la autorización no cubriría la copia nueva, y lo dice.
5. Abre el vault con la passphrase, como `seal` (`cmd/nucleo/env.go#env.unlock`), comprueba que
   la cadena la firma la clave de este vault y pide teclear el principio del hash
   (`cmd/nucleo/erase.go#tecleaElHash`; `--assume-confirmed` en `--json`).
6. En **una** transacción (`internal/store/record.go#Store.AppendRecord`, campos `EraseBlob` y
   `DeleteMeta`) sella el evento `nucleo.erasure.v1` —contenido
   `{"erased_payload_hash":"<h>"}`, la autorización en su `payload_cid`— , borra la copia cifrada y
   los compromisos y guarda en `log_state` el detalle para la alarma. Después vacía el WAL
   (`internal/store/store.go#Store.PurgeWAL`); la base se abre con `secure_delete`, así que lo
   borrado queda en ceros.

`seal` rechaza los tipos `nucleo.*` (`internal/erasure/erasure.go#Reserved`). Es una barandilla,
no la frontera: quien tiene la clave del tenant puede sellar cualquier bloque sin pasar por
`seal`, y por eso lo que decide es la autorización, que comprueba `reconcile` (§2.6).

**En el equipo de la custodia** (§2.6b), `nucleo erasure-key authorize` no abre ningún ledger:
lee la política, pide las tarjetas de supresión en una consola, comprueba que reconstruyen la
`erasureKey` y firma. Lo que devuelve es una línea; no es secreta, porque va a ir en la cadena.

La **alarma de supresión** sale de la cadena y no de una lista aparte:
`cmd/nucleo/alarma_supresion.go#alarmaDeSupresion` busca los eventos
(`internal/store/blocks.go#Store.BlocksOfType`) y abre los que no tienen su reconocimiento en
`log_state` —todos, autorizados o no: la alarma avisa, y lo que decide es `reconcile`—. La
publican en `erasure_alert` los mismos comandos que la de frescura; la cierra
`cmd/nucleo/alert.go#cmdAlertAck` (`cmd/nucleo/alarma_supresion.go#reconoceSupresiones`), que no
pide nada (ADR-032 §G).

### 2.7 `restore --new-passphrase` (ADR-029)

`cmd/nucleo/backup.go#cmdRestore`:

1. Lee las tarjetas (`cmd/nucleo/backup.go#readShares`), reconstruye la KEK
   (`internal/vault/backup.go#RestoreKEK`) y comprueba que es la de este vault sin recibir la DEK
   (`internal/vault/keys.go#CheckKEK`).
2. Lee la passphrase nueva y prepara el cambio sin escribir: `internal/vault/rekey.go#PrepareRekey`
   (salt nuevo, mismos parámetros, misma DEK reenvuelta y comprobada).
3. Emite tarjetas nuevas (`internal/vault/backup.go#BackupKEK`), las enseña y pide la palabra
   (`cmd/nucleo/init.go#tecleaLaPalabra`). Si no coincide, no cambia nada.
4. Escribe salt y DEK juntos: `internal/vault/rekey.go#Rekey.Commit` →
   `internal/store/blobs.go#Store.ReplaceMeta`, una transacción que antes comprueba que las dos
   filas siguen como se leyeron.
5. Comprueba que la passphrase nueva abre (`internal/vault/keys.go#Unlock`).

```mermaid
sequenceDiagram
  participant U as usuario
  participant cli
  participant vt as vault
  participant st as ledger
  U->>cli: tarjetas y passphrase nueva
  cli->>vt: RestoreKEK y CheckKEK
  cli->>vt: PrepareRekey sin escribir
  cli->>U: tarjetas nuevas
  U->>cli: palabra
  cli->>st: ReplaceMeta salt y DEK en una transaccion
  cli->>vt: Unlock con la nueva
```

### 2.8 El testigo, de uno o de varios logs (ADR-030)

`cmd/nucleo/sync.go#cmdWitness`:

1. La configuración: `cmd/nucleo/sync.go#configDelTestigo` —el fichero de `--config`, leído con
   `cmd/nucleo/limits.go#readLimited` y `internal/witness/config.go#ParseConfig` (que usa
   `internal/estricto/estricto.go#Leer`), o un solo log con `--log-origin`/`--log-key`—.
2. La memoria y la clave: `internal/witness/state.go#OpenState` y `cmd/nucleo/sync.go#witnessKey`:
   una clave nueva se crea en exclusiva y en `0600`; una que ya existía se comprueba antes de usarla
   (`cmd/nucleo/keyperms_unix.go#checkKeyPerms`).
3. `internal/witness/witness.go#NewWithState` y `internal/witness/config.go#Config.Apply`:
   `internal/witness/witness.go#Witness.AddLog` por cada activo y
   `internal/witness/witness.go#Witness.RetireLog` por cada retirado.
4. Avisa de la memoria sin configurar (`cmd/nucleo/sync.go#memoriaSinConfigurar` →
   `internal/witness/state.go#PersistentState.Origins`).
5. Sirve: `internal/witness/server.go#Server.Handler`. Un `add-checkpoint` entra por
   `internal/witness/server.go#Server.addCheckpoint` (cuerpo acotado, parseado con
   `internal/witness/protocol.go#UnmarshalAddCheckpoint`) y llega a
   `internal/witness/witness.go#Witness.CosignAt` → `internal/witness/witness.go#Witness.cosign`,
   en este orden: el origin elige la clave —y un log retirado o desconocido se rechaza ahí—, la nota
   se verifica con ella (`internal/checkpoint/checkpoint.go#Verify`), el tamaño anterior declarado
   no puede superar al del checkpoint, y solo entonces, dentro de una transacción de la memoria
   (`internal/witness/state.go#PersistentState.Advance`), se compara con lo recordado
   (`internal/witness/witness.go#checkExtension`) y se cosigna
   (`internal/witness/cosignature.go#Signer.Sign`).

```mermaid
sequenceDiagram
  participant log as ledger del emisor
  participant srv as servidor
  participant w as testigo
  participant mem as memoria
  log->>srv: add-checkpoint
  srv->>w: CosignAt
  w->>w: el origin elige la clave
  w->>w: Verify de la nota
  w->>mem: Advance en transaccion
  mem-->>w: lo recordado
  w->>w: checkExtension y Signer.Sign
  w-->>srv: cosignature
  srv-->>log: 200 con la firma
```

### 2.9 Retirar un log

1. El operador mueve el origin de `logs` a `retired` y reinicia el testigo.
2. `internal/witness/witness.go#Witness.RetireLog` comprueba que la memoria de ese log, si la
   hay, está firmada por la clave dada (enmienda de ADR-030); si no, `ErrRetiredKey` y el testigo
   no arranca.
3. Un `add-checkpoint` de ese origin acaba en `ErrRetiredLog`, que
   `internal/witness/server.go#Server.failCosign` convierte en un 404 con el cuerpo
   `internal/witness/server.go#RetiredBody`.
4. Del lado del emisor, `cmd/nucleo/testigo_errores.go#clasificaFalloDeTestigo` reconoce ese
   cuerpo y lo dice: el testigo dejó de cosignar este log.
5. La ruta de monitorización lo sigue publicando: `internal/witness/server.go#Server.monitorCheckpoint`
   encuentra el origin entre activos y retirados (`internal/witness/witness.go#Witness.originByHash`).

```mermaid
flowchart TD
  cfg[retired en la config] --> ret[RetireLog]
  ret -->|memoria firmada por otra clave| fallo[no arranca]
  ret -->|ok| servir[sirve]
  servir --> add[add-checkpoint del retirado]
  add --> e404[404 log retirado]
  e404 --> cli[la CLI lo explica]
  servir --> mon[GET checkpoint]
  mon --> publica[publica el ultimo]
```

### 2.10 Testigo mutuo

No es un componente nuevo: dos instalaciones, cada una con su ledger y un testigo de varios logs
cuya configuración nombra el log de la **otra**. Lo ensaya de punta a punta
`scripts/ensayo-testigo-mutuo.sh` (job `testigo-mutuo` del CI): cada una sincroniza con el testigo
de la otra; si A restaura un respaldo viejo, el testigo de B lo detecta en el `sync` de A
(§2.3, rollback).

```mermaid
flowchart LR
  la[(ledger A)] -->|sync| tb[testigo de B]
  lb[(ledger B)] -->|sync| ta[testigo de A]
  tb --> mb[(memoria de B)]
  ta --> ma[(memoria de A)]
```

---

## 3. Fronteras de confianza

Lo que entra de fuera y quién lo comprueba antes de usarlo.

| entrada | viene de | la comprueba |
|---|---|---|
| **la política** | quien verifica; un fichero | `cmd/nucleo/policy.go#loadPolicyFile` (tope de tamaño y aviso de permisos) → `internal/policy/policy.go#Parse` (gramática estricta, ADR-018); en TypeScript `sdk/ts/src/policy.ts#parsePolicyText`, en PHP `sdk/php/src/Policy.php#PolicyReader`. Los tres pasan por `testdata/vectors/policy/` |
| **un recibo** | el emisor, a la contraparte | los tres verificadores de §2.5 b, con los vectores de `testdata/vectors/receipt/` y el diferencial |
| **un checkpoint del testigo** | la red | `internal/witness/client.go#Client.Checkpoint` y `internal/witness/client.go#Client.AddCheckpoint` verifican la cosignature contra la clave de la política (`internal/witness/client.go#Client.verifyCosigned`); `internal/logsync/logsync.go#coversLocalState` exige que cubra el estado local |
| **el cuerpo HTTP que recibe el testigo** | cualquiera | `internal/witness/server.go#Server.addCheckpoint` (tope `maxRequestBody`), `internal/witness/protocol.go#UnmarshalAddCheckpoint`, y `internal/witness/witness.go#Witness.cosign`: el origin solo elige la clave, la firma tiene que ser suya |
| **el fichero de configuración del testigo** | quien lo opera | `cmd/nucleo/sync.go#configDelTestigo` (tope y aviso de permisos, `cmd/nucleo/sync.go#avisoDePermisosDeConfig`) → `internal/witness/config.go#ParseConfig` |
| **la salida `--json`** | la CLI, para los SDK | es formato de cable (ADR-025, ADR-027): vectores en `testdata/vectors/cli-json/`, y la validan `sdk/php/src/Contract.php#Contract` y `examples/erp-node/src/contrato.js#sellado` |
| **una autorización de supresión** | la custodia de la clave de supresión, por `erase --authorization`; después, el `payload_cid` de un evento en la cadena | `internal/erasure/autorizacion.go#ParseCID` (forma exacta) y `internal/erasure/autorizacion.go#VerifyCID` contra la `erasureKey` de la política; los vectores, de `testdata/vectors/erasure/` |
| **el documento a sellar, la passphrase, las tarjetas** | quien invoca | `cmd/nucleo/limits.go#readLimited` (topes) y `cmd/nucleo/env.go#readPassphrase` |
| **el propio fichero del ledger** | el disco, que puede estar manipulado | `internal/store/integrity.go#Store.VerifyIntegrity` en cada apertura; con política, la atestación y el firmante se verifican contra claves que no salen del fichero (ADR-016, ADR-017) |

---

## 4. Estados persistentes

### 4.1 El ledger: `nucleo.db` (`internal/store/schema.go#schemaSQL`)

| tabla | qué guarda | quién escribe | mutable |
|---|---|---|---|
| `blocks` | la cadena de bloques firmados | `seal` (`internal/store/record.go#Store.AppendRecord`) | **append-only**: triggers `blocks_no_update` y `blocks_no_delete` |
| `blobs` | el contenido cifrado de cada documento | `seal` (`AppendRecord`) | sin UPDATE (trigger `blobs_no_update`); **sí** DELETE: la supresión, que `erase` hace dentro de la transacción de su evento (ADR-031); `internal/store/blobs.go#Store.DeleteBlob`, que llama la biblioteca (`internal/vault/erase.go#EraseBlob`), no lo usa ningún comando |
| `checkpoints` | las notas cosignadas, una por tamaño | `sync` (`internal/store/checkpoints.go#Store.PutCheckpoint`) | **append-only**: triggers `checkpoints_no_update` y `checkpoints_no_delete` |
| `vault_meta` | clave → valor, mutable por diseño | ver abajo | sí |
| `log_state` | clave → valor, mutable por diseño | ver abajo | sí |

Claves de `vault_meta`:

| clave | qué es | la escribe |
|---|---|---|
| `vault/params/v1`, `vault/id/v1`, `vault/dek/v1` | parámetros de Argon2id con su salt, el id del vault, la DEK envuelta (`internal/vault/keys.go#MetaParamsKey`) | `init`; `restore --new-passphrase` cambia params y DEK juntos (`Store.ReplaceMeta`) |
| `identity/v1` | las claves privadas, cifradas con la DEK (`internal/identity/identity.go#MetaKey`) | `init` |
| `log/pubkey/v1`, `log/origin/v1`, `log/signer-pubkey/v1` | lo público del log, en claro (`internal/store/integrity.go#MetaLogPubKey`) | `init` |
| `log/leaf-rule/v1` | la regla de hoja del log (`internal/store/integrity.go#MetaLeafRuleKey`) | la primera apertura (`Store.checkLeafRule`) |
| `commit/v1/<payload_hash>` | los compromisos del perfil (`cmd/nucleo/profile.go#metaCommitPrefix`) | `seal --profile`, dentro de `AppendRecord` |

Claves de `log_state`:

| clave | qué es | la escribe |
|---|---|---|
| `log/last-signed/v1` | el último checkpoint firmado: el cerrojo que impide firmar dos raíces para el mismo tamaño (`internal/store/checkpoints.go#LastSignedKey`) | `sync`, vía `Log.Sign` |
| `log/last-cosignature/v1`, `log/last-attested/v1` | el último contacto verificado con un testigo (`internal/store/checkpoints.go#LastCosignatureKey`, `internal/store/checkpoints.go#LastAttestedKey`) | `sync` |
| `log/rollback-detected/v1` | un rollback detectado, hasta que un `sync` lo resuelva (`internal/store/checkpoints.go#RollbackKey`) | `sync` (lo pone y lo borra) |
| `log/stale-alarm/v1` | la alarma de frescura (`internal/store/checkpoints.go#StaleAlarmKey`, ADR-028) | `seal`, `status`, `verify`, `reconcile`, `sync` (`cmd/nucleo/alarma.go#registraAlarma`) y `alert ack` (`cmd/nucleo/alert.go#cmdAlertAck`) |
| `seal/idempotency/v1/<hash>` | el registro de cada clave de idempotencia (`cmd/nucleo/idempotency.go#idemPrefix`) | `seal --idempotency-key`, dentro de `AppendRecord` |

### 4.2 El testigo: `testigo.db` y `testigo.db.key`

| dónde | qué guarda | quién escribe | mutable |
|---|---|---|---|
| tabla `witness_logs` (`internal/witness/state.go#PersistentState`) | por cada origin, la nota del último checkpoint que cosignó | `witness serve`, en cada cosignature (`PersistentState.Advance`, en una transacción) | sí, una fila por origin que solo avanza; retirar un log **no** la borra |
| `testigo.db.key` | la clave privada del testigo, `0600` | la primera vez que arranca o que se pide `witness key` (`cmd/nucleo/sync.go#witnessKey`, creación exclusiva) | no: se crea una vez |
| la configuración | qué logs atiende y cuáles están retirados | quien opera el testigo; el testigo solo la lee | — |

```mermaid
flowchart LR
  subgraph ledger[nucleo.db]
    blocks[blocks append-only]
    blobs[blobs sin update]
    checkpoints[checkpoints append-only]
    vmeta[vault_meta mutable]
    lstate[log_state mutable]
  end
  subgraph testigo[testigo.db]
    wlogs[witness_logs una fila por origin]
  end
  seal[seal] --> blocks
  seal --> blobs
  seal --> lstate
  sync[sync] --> checkpoints
  sync --> lstate
  init[init] --> vmeta
  restore[restore] --> vmeta
  serve[witness serve] --> wlogs
```
