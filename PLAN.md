# PLAN.md — Fase actual

Estado: **`v0.3.0-alpha` publicada y verificada** (2 de octubre de 2026). El tag
`v0.3.0-alpha` (commit `b417cb4`) está firmado con SSH —GitHub lo da por válido,
`security@nucleoledger.com`— y el release, verificado dos veces: por el dev desde un
directorio limpio (bundle de Sigstore `Verified OK` sin avisos, `.sig`/`.pem` `Verified OK`,
sha256 OK, `NOTICE` y `AUTHORS` dentro, cero ganchos de prueba), y recompilando el binario
linux/amd64 desde el tag, que coincide byte a byte (sha256
`189090c88c0bbea8d7f3e17957c7ac8508f9b648325d128d2634e2477dab6212`).
`@nucleoledger/verify@0.3.0-alpha.0` está en npm (`latest` y `alpha`) con procedencia, y el
ejemplo Node ya lo usa. Las notas de `docs/releases/v0.3.0-alpha.md` están aplicadas y el
release está publicado como pre-release.

**`v0.3.1-alpha` publicada y verificada** (10 de octubre de 2026, pre-release): cierra los
tres hallazgos de la revisión del 2026-10-03 sobre ADR-029, con su enmienda —una passphrase
olvidada no es una robada—. Tag `v0.3.1-alpha` (commit `5237867`) firmado con SSH y válido
para GitHub; el release, verificado desde un directorio limpio (bundle y `.sig`/`.pem`
`Verified OK`, sha256 OK, `NOTICE` y `AUTHORS` dentro, cero ganchos de prueba) y
recompilado byte a byte desde el tag con go1.27.2 (sha256
`ebfeb36b7dc471d76c5c815800b9c24b1aad78ee7a0312059c2e59a1201f0d24`); sus notas, aplicadas.
El SDK sigue en 0.3.0-alpha.0.

**`v0.4.0-alpha` publicada y verificada** (17 de octubre de 2026, pre-release; preparada en el Sprint 18): el testigo de
varios logs con su kit y el testigo mutuo (Sprint 15), el mapa del sistema vigilado por el CI
(Sprint 16), la supresión con su arreglo de `receipt --out` (Sprint 17), la enmienda que
intentó impedir usar la supresión para borrar huellas (Sprint 18) y la que de verdad lo
impide, la autoridad de supresión (Sprint 19, ADR-032). PROTOCOL 0.7-draft. Notas en
`docs/releases/v0.4.0-alpha.md`; la actualización desde v0.3.1-alpha, ensayada con el
binario publicado. El SDK de TypeScript pasa a 0.4.0-alpha.0 (la política con `erasureKey`), **ya publicado**
el 2026-10-15 desde el tag `vsdk-0.4.0-alpha.0` (commit `ec21632`), antes que el binario.
Tag `v0.4.0-alpha` (commit `978156f`) firmado con SSH; el release, verificado desde un
directorio limpio y recompilado byte a byte desde el tag con go1.27.2 (sha256
`9a52a4e73475cf4a23fe0beec82b9dfcece573e26567ea8c7280989d1a82a779`); sus notas, aplicadas.

**`v0.5.0-alpha` publicada** (Sprints 28 a 35b; tag del 17 de noviembre de 2026): la rotación
de la clave de supresión y la regularización (ADR-033), y la firma ML-DSA-44 del log
verificada por el verificador de Go con `logMLDSAKey` en la política, con la orden nueva
`nucleo verify-receipt` (ADR-034). PROTOCOL 0.8-draft. `@nucleoledger/verify@0.5.0-alpha.0`
**ya publicado** el 2026-11-17 desde el tag `vsdk-0.5.0-alpha.0` (commit `a4ca446`),
reconstruido byte a byte; el ejemplo Node, con él. La actualización desde v0.4.0-alpha,
ensayada con el binario publicado. Notas en `docs/releases/v0.5.0-alpha.md`. Tag
`v0.5.0-alpha` (commit `cdc36c4`) firmado con SSH; el release, verificado desde un directorio
limpio y recompilado byte a byte desde el tag con go1.27.2 (sha256
`37a7c5b6556a148587bfc149024880dcba140dd5e6cc70b9fa805b8527b441e2`), y el primero cuyo
`nucleo version` dice la versión, el commit y la fecha; sus notas, aplicadas, y **publicada**
como pre-release el 2026-11-19 (02:18:30 UTC).

**`v0.6.0-alpha` publicada** (Sprints 36 a 42; tag sobre `281d6c2`, CHANGELOG del 25 de
noviembre de 2026): la anulación de una factura emitida sin tocarla, `nucleo void` y `voided` en
`reconcile` (ADR-035, PROTOCOL 0.9-draft §5.2); el base64 canónico en los tres verificadores
(G66); las carreras de `void` (H1 de la revisión del 2026-11-25) y de `erase`, cerradas.
`@nucleoledger/verify@0.6.0-alpha.0` **ya publicado** desde el tag `vsdk-0.6.0-alpha.0` (commit
`e28156d`), reconstruido byte a byte; el ejemplo Node, con él. La actualización desde
v0.5.0-alpha, ensayada con el binario publicado, con un `void` de una factura de la 0.5. Notas en
`docs/releases/v0.6.0-alpha.md`. Tag `v0.6.0-alpha` firmado con SSH; el release, verificado desde
un directorio limpio, recompilado byte a byte desde el tag con go1.27.2 (sha256
`6da0f62fced4b9a010c0c18476e127b3802a1ec86d037e858e955fb7e3f71655`) y probado con el binario
descargado (`void` y `reconcile` incluidos); sus notas, aplicadas, y **publicada** como
pre-release el 2026-11-26 (06:12:26 UTC, `publishedAt`).

**La cadena de suministro de los workflows** (Sprint 43): todas las actions fijadas por SHA y
las de `release.yml` en node24 o composite; goreleaser exacto; el job `workflows` con actionlint
y zizmor; el release en seco en el CI (`release-snapshot.yml`); Dependabot semanal con cooldown
(G67). Pendientes como decisión aparte: cosign 3 y Node/PHP exactos (`TODO.md`).

**Dependencias al día y CI robusto** (Sprint 44): reintentos en las descargas del CI y `ci.yml`
sin runs duplicados; la PR #4 de Go fusionada, con el ensayo de actualización desde
v0.5.0-alpha en verde; las de npm de la PR #5 aplicadas a mano, cada una verificada —el bundle
de `web/verify` con dos líneas equivalentes, y el `dist/` del SDK idéntico byte a byte con
TypeScript 7—.

**ADR-036, la huella de la política** (Sprint 45, propuesta; Sprint 46, **ACEPTADA** el
2026-12-02): un valor de 64 cifras que emisor y contraparte comparan en vez de la política
entera, en un anexo firmado con la firma electrónica del emisor, para que el «medio autenticado»
de PROTOCOL §3.1 sea operable; y la huella esperada en la verificación. PROTOCOL 0.10-draft, §3.4
normativa, sin cambio de cable. Y `ci.yml`, sin tags. **Implementada en el Sprint 47**: Go
(`nucleo policy`, `sync`, `reconcile`, `verify-receipt --expect-fingerprint`), los SDK de
TypeScript y PHP y la página, con el diferencial comparando la huella byte a byte (G68–G70).
Con las enmiendas de los Sprints 48 y 49, de tres rondas adversariales. **Publicándose en el
Sprint 50**: el SDK `@nucleoledger/verify@0.7.0-alpha.0` ya está en npm (2026-12-24, reconstruido
byte a byte); falta el binario v0.7.0-alpha. ADR-012 (VRF), **rechazada** el 2026-12-16. Cuando el dev lo decida, el `Sealer` de PHP envuelve `void`.

El detalle de lo hecho entre `v0.1.0-alpha` y aquí —Sprints 7 a 14: seis rondas
adversariales (la revisión del 2026-09-10, las tres auditorías del 2026-09-12 y las revisiones
del 2026-09-13 y del 2026-09-19), el SDK de PHP, el ensayo de operación, el ejemplo de integración— vive
en `CHANGELOG.md` y en `docs/adr/`, no aquí.

# 🎯 DÓNDE ESTÁ EL PROYECTO

La v1 cumple su criterio de éxito de punta a punta como script
(`scripts/demo-criterio-exito.sh`) y como aplicación (`examples/erp-node`, en CI). Tres
verificadores —Go, TypeScript y PHP escrito desde la especificación— coinciden en
cada mutación del diferencial. Lo que falta sigue sin ser criptografía, y la revisión
externa del 10-sep-2026 lo dijo en una frase que conviene no suavizar:

> Falta quién atestigua, cómo sella el PHP del ERP en la misma transacción, qué
> pasa cuando restauran el backup, qué dice el recibo ante un juez, y una
> auditoría que no sea otro modelo.

De esos cinco frentes, tres están cerrados: el sellado desde PHP (Sprint 8, ADR-021),
el backup restaurado (ensayo de operación del Sprint 10: el rollback detectado ya no
se olvida) y el recibo ante un juez (aviso legal dentro del recibo, destinatario
firmado por ADR-015). Quedan dos. **Quién atestigua**, a medias: el software para que un tercero
atestigüe existe y está ensayado en el CI —el testigo de varios logs (ADR-030), el testigo
mutuo y el kit del operador—, pero ningún tercero independiente lo opera todavía. Y **la
auditoría que no sea otro modelo**, pendiente.

# 📋 LO QUE QUEDA

El backlog atómico está en `TODO.md`. En resumen:

**Del dev, fuera del código**
- El tutorial cronometrado con alguien de fuera del proyecto, sobre el ejemplo Node.
  La parte mecánica está medida (~15 s de clon a recibo verificado); falta la de
  comprensión, que es la mitad de CONCEPTO §18 que no se puede fabricar desde dentro.

**De producto**
- **Producto-testigo.** Sin testigos que el emisor no controle, el tiempo demostrable
  no existe para una pyme: testigo mutuo entre instalaciones, o un tercero con
  incentivo (contador, certificadora, colegio de abogados). **El software está** desde el
  Sprint 15 —un testigo para varios logs con retirada (ADR-030), el testigo mutuo ensayado
  en el CI, y el kit del operador en `deploy/witness/`—; lo que falta es que lo opere
  alguien de fuera, y eso no lo hace el autor (CONCEPTO §1 y §7).
- **Identidad de registro y eventos `issued`/`voided`** en el perfil genérico: las
  facturas se anulan y `reconcile` no lo modela. Toca el protocolo; pide ADR.

**La 0.5: ADR-033 y ADR-034, ACEPTADOS el 2026-10-18**
- **ADR-033: rotación de erasureKey.** ACEPTADO el 2026-10-18; implementado en Go (Sprint C1,
  Sprint 30: G47–G49); TS y PHP leen `retiredErasureKeys` con la gramática de Go (Sprint D,
  Sprint 32: G55; no implementan supresión); la documentación de operación y la rotación
  ensayada con el binario, en el Sprint 33 (E1: OPERACION §3, G58); el ejemplo y la preparación del tag, en el Sprint 34 (E2); en el tag `v0.5.0-alpha` (Sprint 35). `retiredErasureKeys` (clave → corte) en la política,
  para que rotar no invalide las supresiones históricas (era el límite L21, reescrito en el
  C1); `sync --policy-file`
  imprime el fragmento con el corte dentro de lo atestiguado; una supresión no autorizada se
  puede regularizar con la clave nueva y `reconcile` sale con 0 y un aviso permanente.
- **ADR-034: verificar ML-DSA-44.** ACEPTADO el 2026-10-18; vectores listos (Sprint 29);
  implementado en Go (Sprint C2, Sprint 31: G50–G53) y en TS, PHP y la página (Sprint D,
  Sprint 32: G55–G57); README, operación y el ensayo desde v0.4.0-alpha, en el Sprint 33
  (E1: G59); el SDK 0.5.0-alpha.0, publicado el 2026-11-17, y el binario, en el tag `v0.5.0-alpha` (Sprint 35). `logMLDSAKey` en la
  política; Go la verifica con `crypto/mldsa`, también en la orden nueva `nucleo
  verify-receipt` (recibos ajenos); TS, PHP y la página dicen `"present-unverified"`
  (opción B): exigen la línea y su longitud, no la verifican, con la divergencia declarada
  en el diferencial. L23: solo la comprueba Go, y solo con `logMLDSAKey`.
- Una sola subida de la política (PROTOCOL 0.8-draft) y una sola 0.5, que sale solo con los
  dos implementados. Los sprints, en orden, en `TODO.md` («La 0.5»). **E1 hecho** (Sprint 33:
  documentación, ensayos y el SDK 0.5.0-alpha.0 listo); **E2 hecho** (Sprint 34: el SDK
  0.5.0-alpha.0 publicado y reconstruido byte a byte, el ejemplo con él y la política entera,
  el ensayo en verde, CHANGELOG, notas y estado a v0.5.0-alpha); **cierre hecho** (Sprint 35:
  el tag `v0.5.0-alpha`, verificado y recompilado byte a byte; las notas, con la evidencia).
  Lo siguiente: **ADR-035**, los eventos `issued`/`voided`.
- **ADR-035 PROPUESTA** (Sprint 36, 2026-11-22), sin código: la anulación como evento del núcleo
  `nucleo.void.v1` —la emisión es el propio bloque de la factura, sin evento `issued`—, firmado
  por el tenant porque no disculpa ningún hallazgo, con la lista `voided` en `reconcile` y el
  límite L24 propuesto; PROTOCOL §5.2 escrito como propuesto (0.9-draft, no normativo). La
  norma, en `docs/investigacion/sri-anulacion-2026-11.md`.
- **ADR-035 ACEPTADA** (Sprint 37, 2026-11-23), sin código: PROTOCOL pasa a **0.9-draft** con
  §5.2 normativo y pendiente de implementación, L24 aceptado y los vectores en
  `testdata/vectors/void/`. `voided` es siempre array; `nucleo void --block N` es el camino
  principal.
- **ADR-035 implementada** (Sprint 38) y **publicada en v0.6.0-alpha** (2026-11-26): `nucleo
  void`, `voided` y las reglas R1–R6 en `reconcile`, el recibo de una anulación verificando sin
  cambios en los tres SDK y en v0.4.0-alpha, el tercero sin Núcleo y el ensayo contra el
  binario de v0.5.0-alpha. Pendiente, cuando el dev lo decida: el `Sealer` de PHP envuelve
  `void`.
- **Base64 canónico en los tres verificadores** (Sprint 38b), por un hallazgo del fuzzer en
  `proof.Parse`: una sola regla en Go, TS y PHP, veinte vectores y el diferencial; PROTOCOL
  §3.1 lo aclara sin cambiar el formato. Ningún veredicto de un recibo completo cambia.
- **La congelación de la 0.8-draft terminó con la publicación de v0.5.0-alpha** (2026-11-19;
  regía desde el 2026-11-13). **El próximo cambio de protocolo entra solo por ADR-035**: la
  anulación del SRI con eventos `issued`/`voided`. Lo demás apuntado sigue en «Después de la
  0.5» en `TODO.md`. Los segmentos (PROTOCOL §7) quedan diferidos y no
  normativos en 0.x (enmienda del 2026-11-13).

**Anotado, sin urgencia**
- **cosign 3 en el CI de releases.** Hoy se firma con cosign 2.5.2 para publicar a la
  vez `.sig`/`.pem` y el bundle de Sigstore; cosign 3 ya no produce los primeros sin
  bundle. Pasar a cosign 3 es pasar a publicar solo el bundle: una decisión, no una
  actualización (ver `release.yml` y `docs/RELEASING.md`).
- **La versión de Go está fijada** en la directiva `toolchain` de `go.mod` (Sprint 15): los
  parches de Go ya no llegan solos y hay que subirlos a propósito (RELEASING, «La versión
  de Go»).

# 🧠 DECISIONES YA TOMADAS (no se re-litigan)

Detalle y fuentes en `docs/adr/`. Resumen de lo que está cerrado:

- Protocolo base **C2SP** (checkpoint, cosignature v1, witness HTTP, proof) — ADR-001, ADR-011.
- Ed25519 sobre digest SHA-256, **más ML-DSA-44** como firma adicional del log por
  la extensión `0xff` de `signed-note` — ADR-007 y su addendum. Las cosignatures
  de testigo siguen siendo Ed25519. La firma ML-DSA se emite, pero ningún verificador
  publicado la comprueba todavía (L23).
- Tiempo declarado vs. demostrable, con política obligatoria para lo segundo — ADR-002.
- Compromisos **HMAC-SHA-256** con subclave por tenant; el VRF queda descartado
  para el ledger porque da verificabilidad pero no privacidad — ADR-003 y su
  enmienda, ADR-012.
- SLIP-0039 2-de-3 para el respaldo de la KEK — ADR-004, ADR-010.
- **CLI como modo primario**, sin daemon obligatorio — ADR-005.
- SQLite append-only con apertura rápida respaldada por checkpoint cosignado — ADR-009 y sus enmiendas.
- **`leaf/v2`**: la firma del bloque dentro de la hoja de Merkle — ADR-014. El emisor
  firma el recibo entero, destinatario incluido — ADR-015.
- La atestación solo cuenta si **verifica**, y la política es la única raíz de
  confianza y un formato de cable — ADR-016, ADR-017, ADR-018.
- Tiempo firmado con resolución de **segundo** — ADR-019.
- Sellado **idempotente y atómico** — ADR-020. SDK de PHP: verificador nativo,
  sellador envoltorio — ADR-021.
- Una comparación que no se puede hacer no es un veredicto — ADR-022. Entropía dentro
  del payload frente a la enumeración de `payload_hash` — ADR-023.
- La salida `--json` es un formato de cable, con **clase de error** ortogonal al código
  de salida — ADR-025, ADR-027. El ejemplo de integración vive en este repositorio y
  usa el SDK publicado — ADR-026.
- La alarma de frescura se guarda en el ledger y `seal` sella siempre por omisión — ADR-028.
- Con dos tarjetas, `restore` fija una passphrase nueva y emite tarjetas nuevas, en una
  transacción; el `Sealer` acepta `0640 root:www-data` — ADR-029, y su enmienda: eso es
  para una passphrase olvidada; si se robó, hace falta un log nuevo.
- Un testigo para varios logs, con un fichero de configuración estricto y logs retirados que
  conservan su memoria — ADR-030.
- La supresión tiene comando: `nucleo erase` borra el contenido y sus compromisos, sella un
  evento sin datos personales y `reconcile` la distingue de un faltante — ADR-031, aceptado, y
  su enmienda: cada supresión abre una alarma. Una supresión solo cuenta si la autoriza la
  clave de supresión de la política, que no está en el servidor — ADR-032 (aceptado), que
  sustituye a las dos tarjetas de la enmienda.

# ✅ MÓDULOS ESTABLES (NO TOCAR)

- `internal/jcs` — RFC 8785 nativo; pasa los vectores oficiales. Congelado.
- `internal/ledger` — header/hash/firma/cadena y Merkle RFC 6962 con inclusión y
  consistencia. Ampliar, no reescribir.
- `internal/keys` — helpers Ed25519. **Solo lo usan los históricos** —`cmd/nucleo-demo/` y los
  `cmd/nucleo-poc*/`— y un benchmark de `internal/ledger/`; ningún paquete del producto lo
  importa (comprobado con `go list` en el Sprint 17). Se queda como está, igual que ellos.
- `cmd/nucleo-demo`, `cmd/nucleo-poc*` — pruebas de concepto históricas. Compilan y
  se quedan como referencia de cómo se llegó hasta aquí; **no se editan**. El
  producto es `cmd/nucleo`.

# 🚫 FUERA DE ALCANCE, A PROPÓSITO

Escrito aquí para que no se confunda "no hecho" con "olvidado":

- **Dual-license con texto y precio.** Decisión de negocio, no de ingeniería.
- **Auditoría humana pagada.** Cuando haya ingresos. Hasta entonces el README dice,
  en su primera frase, que no hay auditoría profesional, y eso no se maquilla.
- **HSM.** v1 es software-only; queda documentado como límite, no como pendiente.
