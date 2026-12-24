# TODO.md — Backlog atómico

Estado: **`v0.7.0-alpha`** **publicada** como pre-release el 2026-12-24 (12:35:12 UTC; tag firmado sobre
`3f48f47`, binario linux/amd64 recompilado byte a byte, `6d4501b6…`) (Sprints 45 a 50): la huella de la política
(ADR-036, PROTOCOL 0.10-draft §3.4) y el `Sealer` de PHP en Linux y macOS con PHP 8.1 y 8.2.
`@nucleoledger/verify@0.7.0-alpha.0` **publicado** en npm con procedencia el 2026-12-24 (03:04 UTC;
tag `vsdk-0.7.0-alpha.0`, commit `e5177d5`; reconstruido byte a byte, sha1 `d89d1c11…`), y el
ejemplo lo fija. Los ensayos de actualización desde v0.6.0-alpha y v0.5.0-alpha, y el de la
anulación, en verde.
Antes, **`v0.6.0-alpha`** **publicada** como pre-release el 2026-11-26 (06:12:26 UTC)
(tag firmado con SSH, commit `281d6c2`; Sprints 36 a 42): el release lo creó el CI (run
45763694062), y ese día se verificó desde un directorio limpio —cosign con las dos recetas y
con la identidad de v0.5.0-alpha rechazada, sha256, procedencia SLSA, el commit en el
certificado— y se recompiló byte a byte desde el tag (sha256 `6da0f62f…`, la tabla de
RELEASING); con el binario descargado, `seal`, `sync`, `receipt`, `void` y `reconcile`, y sus
recibos verificados con el SDK 0.6 de npm, el de PHP del tag y `verify-receipt`. Las notas, con
esa evidencia, en `docs/releases/v0.6.0-alpha.md`. `@nucleoledger/verify@0.6.0-alpha.0`
**publicado** en npm con procedencia el 2026-11-26 (04:15 UTC; tag `vsdk-0.6.0-alpha.0`, commit
`e28156d`; `latest` y `alpha`; reconstruido byte a byte), y el ejemplo lo fija.
El release anterior es **`v0.5.0-alpha`** (tag firmado con SSH, commit `cdc36c4`),
**publicado** como pre-release el 2026-11-19 (02:18:30 UTC), verificado desde un directorio
limpio y recompilado byte a byte desde el tag (sha256 `37a7c5b6…`). El anterior,
`v0.4.0-alpha`.
Lo detallado de cada versión vive en `CHANGELOG.md`.

El histórico de tareas cumplidas se resume por sprint: el detalle vive en los
commits, en `CHANGELOG.md` y en `docs/adr/`, que es donde hay que buscarlo. Una
lista de 70 casillas marcadas no es memoria del proyecto, es ruido.

## Hecho, por sprint
- [x] **Fase D + Fase 0** — JCS RFC 8785 nativo con vectores oficiales y fuzzing;
      bloque firmado y cadena; Merkle RFC 6962 con inclusión y consistencia;
      checkpoint C2SP; cosignature simulada; recibo tlog-proof; CI en tres SO.
- [x] **Sprint 2** — `internal/store` SQLite append-only; `internal/vault`
      (Argon2id → KEK → DEK, XChaCha20-Poly1305 con AAD no ambiguo); respaldo
      SLIP-0039 con los 45 vectores de Trezor; apertura rápida respaldada por
      checkpoint cosignado (10^5 bloques: 8,66 s → 412 ms) y `VerifyFull`.
- [x] **Sprint 3** — testigo HTTP real completo; reconciliación; detección de
      rollback por memoria del testigo; segunda firma ML-DSA-44 vía extensión
      `0xff`; cerrojo anti-retroceso duradero (`log_state`).
- [x] **Sprint 4** — `cmd/nucleo` con códigos de salida 0/1/2/3; vectores de
      recibo cross-lenguaje; `sdk/ts` con cero dependencias de runtime;
      `web/verify` estático.
- [x] **Sprint 5** — compromisos HMAC con subclave por tenant; perfil Ecuador
      (`sri.factura.v1`, `sas.acta.v1`); el criterio de éxito como script
      ejecutable; tutorial con salidas reales; spike VRF (ADR-012).
- [x] **Sprint 6 + pre-lanzamiento** — README y CHANGELOG; release firmado
      (goreleaser + cosign keyless + procedencia SLSA); los 6 hallazgos de la
      auditoría pre-pública (ADR-013); publicación npm con trusted publishing.

## Tareas del dev (fuera del código)
- [x] Organizaciones `nucleoledger` en GitHub y `@nucleoledger` en npm; dominio; 2FA; LICENSE
- [x] Configurar el trusted publisher de `@nucleoledger/verify` en npmjs.com —
      verificado el 2026-09-25: el tag `vsdk-0.2.0-alpha.0` publicó sin token y
      `npm audit signatures` da «1 package has a verified attestation»
      (publish-npm.yml, commit `669eaf2`)
- [x] Crear el buzón `security@nucleoledger.com` — operativo, confirmado por el dev
      el 2026-09-25
- [x] Publicar `v0.2.0-alpha` y verificarla desde un directorio limpio con la receta
      de RELEASING — hecho por el dev el 2026-09-25 (cosign v3.1.3)
- [x] Activar el reporte privado de vulnerabilidades en GitHub — activado por el dev el
      2026-09-25; comprobado el 2026-09-26 con la API
      (`repos/nucleoledger/nucleo/private-vulnerability-reporting` → `{"enabled":true}`)
- [x] Publicar `v0.3.0-alpha` y `vsdk-0.3.0-alpha.0` con los tags firmados con SSH —
      hecho por el dev; el release, verificado por el dev desde un directorio limpio y
      recompilado aquí byte a byte desde el tag el 2026-10-02 (sha256 en RELEASING); el
      SDK, en npm como `latest` y `alpha`
- [x] Completar el sha256 y la verificación en `docs/releases/v0.3.0-alpha.md`
- [x] Subir `examples/erp-node` a `@nucleoledger/verify@0.3.0-alpha.0`
- [x] Aplicar las notas al borrador (`gh release edit v0.3.0-alpha --notes-file …`) y
      publicarlo — notas aplicadas el 2026-10-02; publicado por el dev como pre-release
      (2026-10-03T04:43:29Z UTC)
- [x] Publicar `v0.3.1-alpha` (tag firmado con SSH) y completar el sha256 y la
      verificación en `docs/releases/v0.3.1-alpha.md` — publicada por el dev como
      pre-release el 2026-10-10 (02:30:55 UTC); verificada y recompilada byte a byte desde
      el tag; notas aplicadas
- [ ] Cronometrar el tutorial con alguien de fuera del proyecto, sobre el ejemplo
      Node (`examples/erp-node`) — verificar: una hora medida, no estimada por quien
      lo escribió. La parte mecánica ya está medida (de clon a recibo verificado,
      ~15 s en caliente, ~35 s en frío); falta la de comprensión, que es la que
      cierra CONCEPTO §18
- [x] Decidir sobre ADR-012 (VRF) — RECHAZADA por el dev el 2026-12-16. ADR-014 y ADR-015 están aceptadas e implementadas
      desde el Sprint 7b
- [x] Decidir si `restore` debe poder fijar una passphrase nueva (re-envolviendo la clave
      de datos) — decidido que sí por el dev el 2026-09-28: ADR-029, Sprint 14
- [x] Decidir si `sync` debe aceptar una política con varios testigos y elegir uno por
      nombre — decidido que sí por el dev el 2026-09-28; hecho en el Sprint 14

## Sprint 7 — cerrar la revisión externa
- [x] Ningún binario compilado en el árbol; `.gitignore` con rutas ancladas (P0)
- [x] PLAN/CLAUDE/AGENTS/TODO dicen la verdad del repo (deriva documental)
- [x] README: ML-DSA-44 es firma ADICIONAL del log vía extensión `0xff`; las
      cosignatures de testigo siguen Ed25519 — nada de post-cuántico de punta a punta
- [x] Disclaimer legal en español EN el recibo y en el verificador HTML
- [x] El destinatario del recibo se etiqueta "(anotado por el emisor, no firmado)"
- [x] `docs/adr/ADR-014-hoja-y-firma.md` — spike de decisión, sin implementar
- [x] `docs/adr/ADR-015-destinatario.md` — spike de decisión, sin implementar
- [x] Política *fail-stale*: umbral configurable (72 h por omisión); `status` y
      `seal` avisan por stderr y en `--json`; `verify` lo reporta. Reloj inyectado
- [x] `init --kdf-profile {default,constrained}` con los parámetros persistidos y
      honrados por `Unlock`, y el coste de ambos perfiles MEDIDO
- [x] Fuzzers de todos los formatos de cable: note firmada, checkpoint,
      cosignature, recibo y cuerpo de la petición del testigo

## Sprint 12 — que funcione como promete y se opere sin ayuda
- [x] ADR-028: la alarma de frescura durable, `alert status|ack`, `--fail-on-stale` y el hook
      `onStale` en el SDK de PHP y el ejemplo Node — test sin leer stderr
- [x] `docs/OPERACION.md`, cada instrucción comprobada
- [x] Los requisitos del hosting, lo primero del README del SDK de PHP
- [x] Las «auditorías externas» renombradas como lo que fueron: revisiones de un modelo

## Sprint 13 — higiene de seguridad y procedencia
- [x] CodeQL, conversiones de enteros (6): tamaños de árbol que llegan de fuera, con
      comprobación de rango y test en el límite
- [x] CodeQL, reserva de memoria (1): tope explícito `MaxNoteBody` al cuerpo cosignado
- [x] CodeQL, hash débil (2): falso positivo —es el key ID de signed-note, sobre el origin y la clave pública—, descartado en GitHub con la justificación
- [x] CodeQL, registro en claro (3): falso positivo —setup.js imprime rutas, no contenido—, ahora comprobado en CI
- [x] CodeQL, permisos de los workflows (6): `ci.yml`, y revisar `release.yml` y `publish-npm.yml`
- [x] `NOTICE` (y `AUTHORS`) dentro de los archivos del release
- [x] El nombre legal completo del titular en los avisos de copyright
- [x] La procedencia de los vectores RFC 6962: transparency-dev/merkle, contrastada valor a valor

## Sprint 14 — las dos decisiones pendientes del Sprint 12, y preparar v0.3.0-alpha
- [x] ADR-029: el cambio de passphrase atómico en el vault (`store.ReplaceMeta`,
      `vault.PrepareRekey`), probado matando el proceso a medias de la transacción
- [x] `restore --new-passphrase[-file]` con tarjetas nuevas y confirmación tecleada,
      probado matando el proceso en cada frontera; el `Sealer` acepta `0640 root:www-data`;
      OPERACION y el tutorial corregidos
- [x] `sync` con la política de los clientes: varios testigos y `--witness-name` para elegir
- [x] Preparar v0.3.0-alpha: CHANGELOG, notas del release, `sdk/ts` 0.3.0-alpha.0, tag
      firmado con SSH en RELEASING — sin tag ni push

## Revisión del 2026-10-03 (ADR-029) y v0.3.1-alpha
- [x] El informe, recuperado de la sesión de OpenCode y versionado tal cual
- [x] MEDIA: el seal ya desbloqueado durante restore — se deja, con test y razón escrita
- [x] La enmienda de ADR-029: passphrase olvidada frente a robada, en la CLI, OPERACION y
      el tutorial
- [x] BAJA: KEK, DEK y passphrase borradas de memoria en cuanto sobran, con el límite escrito
- [x] BAJA documental: el tutorial repite lo de las copias antiguas, con test
- [x] Preparar v0.3.1-alpha: CHANGELOG y notas, sin tag ni push
- [x] El lint del CI en rojo (run 38002811302): golangci-lint v2.14.0, y `scripts/lint.sh`
      para que el lint local use la versión y el Go que fija ci.yml

## Sprint 15 — el producto-testigo como software, para que lo opere un tercero
- [x] 0. El Go fijado en go.mod (`toolchain go1.27.2`), en local y en todos los workflows;
      reproducible byte a byte, comprobado
- [x] 1. ADR-030: un testigo para varios logs (`witness serve --config`), con altas, bajas,
      logs retirados y memoria aislada por log; `--log-origin`/`--log-key` siguen igual
- [x] 2. El testigo mutuo, ensayado con dos procesos en local y en el CI
      (`scripts/ensayo-testigo-mutuo.sh`); qué garantiza y qué no, en OPERACION §1
- [x] 3. El kit del operador (`deploy/witness/`), validado en el CI
      (`scripts/valida-kit-testigo.sh`), con su guía
- [x] 4. El CONCEPTO enmendado a la vista: no hay `nucleod`, y el VRF no va en el ledger

## Sprint 16 — el mapa del sistema, y que no se desfase
- [x] 1. `docs/ARQUITECTURA.md`: componentes con el grafo real de imports, los flujos con
      fichero y función, fronteras de confianza y estados persistentes; once bloques Mermaid
      validados
- [x] 2. `docs/GARANTIAS.md`: 37 garantías con su ADR y su test, 19 límites; lo que no tiene
      test, marcado
- [x] 3. `cmd/nucleo/mapa_test.go`: el CI falla si el mapa cita algo que no existe, con un
      autotest que demuestra que muerde
- [x] 4. La clave de un log retirado comprueba su memoria (enmienda de ADR-030)
- [x] 5. Decidir sobre los hallazgos del mapa (informe del Sprint 16): decididos en el
      Sprint 17

## Sprint 17 — la revisión del 2026-10-10, y los hallazgos del mapa
- [x] 1. El informe de OpenCode versionado tal cual
      (`docs/revision-externa-modelo-20261010.md`)
- [x] 2. ALTA: con `--out`, `receipt` ya no deja en disco un recibo que no verificó
- [x] 3. Medias y bajas del informe: ARQUITECTURA y GARANTIAS corregidas donde tenía razón
- [x] 4. Supresión: ADR-031 (propuesta) y `nucleo erase`, con evento sellado sin datos
      personales, `reconcile` que la distingue de un faltante y el dato fuera del disco
- [x] 5. Enmiendas a la vista: PROTOCOL §3, §6 y §9, y ADR-005; `internal/keys` anotado en
      PLAN; verificar recibos ajenos desde la CLI, anotado en TODO
- [x] 6. Mermaid en el CI: `tools/mermaid/` con su lockfile, autoprueba que demuestra que
      rechaza un bloque roto, y el job `mermaid`
- [x] 7. `scripts/compuerta.sh` sustituye a `Taskfile.yml`: la compuerta completa con una
      orden, sale con 1 si falla un paso; documentada en CONTRIBUTING, CLAUDE.md y AGENTS.md

## Sprint 18 — la enmienda de ADR-031, y v0.4.0-alpha
- [x] 1. La supresión ya no sirve para borrar huellas: el ataque con el fichero de la
      passphrase, reproducido y luego invertido; `erase` exige dos tarjetas tecleadas en una
      consola, y cada supresión abre una alarma (`erasure_alert`, `onErasure` en PHP y en el
      ejemplo Node) que solo cierra `alert ack`; L20 en GARANTIAS
- [x] 2. PROTOCOL 0.6-draft: `nucleo.erasure.v1` registrado, y §5 nombra la excepción; el
      Taskfile, enmendado en CONCEPTO
- [x] 3. v0.4.0-alpha preparada: CHANGELOG, notas y el coste de venir de v0.3.1-alpha

## Sprint 19 — la autorización de las supresiones (ADR-032), antes de publicar v0.4.0-alpha
- [x] 1. ADR-032 (propuesta): la clave de supresión fuera del servidor, `erasureKey` en la
      política de los tres parsers con vectores de `generar.py`, la autorización en el
      `payload_cid` del evento con `through`; las tarjetas del vault dejan de pedirse en
      `erase` y `alert ack` sigue sin firma. PROTOCOL 0.7-draft
- [x] 2. Tests de la regla: el evento firmado solo por el tenant no cuenta (fallaba con el
      código anterior: salía 0), la supresión autorizada sí y su recibo la demuestra a un
      tercero sin Núcleo, y la autorización de otra clave o de otro hash no cuenta
- [x] 3. GARANTIAS (G40–G46, L20–L21) y ARQUITECTURA al día
- [x] 4. CHANGELOG y notas de v0.4.0-alpha: las dos rondas, tal como fueron
- [x] 5. Dependabot #5 (KaTeX en `tools/mermaid/`): sin versión de mermaid que admita la
      corregida, y no alcanzable en el validador; justificado en `tools/mermaid/AVISOS.md` y
      descartado en GitHub

## Sprint 19b — lo que impide publicar v0.4.0-alpha
- [x] 0. ADR-032 aceptado por el dev
- [x] 1. Las órdenes impresas se entrecomillan según la plataforma (CI rojo en windows-2025)
- [x] 2. Una sola política: `@nucleoledger/verify` 0.4.0-alpha.0 preparado, con su migración;
      el ejemplo pasa a una sola política cuando el paquete esté en npm
- [x] 3. El ensayo de actualización desde v0.3.1-alpha, repetido con el código final
- [x] 4. Revisión de ARQUITECTURA, GARANTIAS y CLI-JSON; el diagrama de la supresión con los
      dos equipos

## Sprint 20a — el límite de tiempo del CI #70, y la revisión del 2026-10-11
- [x] 0. La revisión externa del 2026-10-11, versionada tal cual con su procedencia
- [x] 1. CI #70: la suite de `cmd/nucleo` agotó los 10 min en macos-26. Medida, los tests por
      `--kdf-profile constrained` salvo los que prueban el perfil, y `-timeout` explícito
- [x] 2. H1: `reconcile --json` emite un solo objeto también si falla `VerifyFull`; un valor
      JSON y EOF, exigido en todos los tests `--json`
- [x] 3. H5 y H6: G44 dice que la autorización de supresión solo la comprueba Go; el
      comentario de `internal/erasure` con el formato de 0.7-draft
- [x] 4. H7: la compuerta exige el bit de ejecución de `scripts/*.sh` en el índice
- [x] 5. Los huecos de G42 (`alert ack` no cuenta una supresión) y de la política de otro origin
- [x] 6. ADR-033 candidato anotado: la rotación de `erasureKey`
- [x] 7. Cierre parcial: tabla en la revisión, CHANGELOG, compuerta en verde

## Sprint 20b — PowerShell, el ensayo con firma, shellcheck y el tercero en el CI
- [x] 1. H2/H3: en Windows, las órdenes impresas son para PowerShell; test con la consola de
      verdad (powershell.exe, pwsh, sh) y enmienda de ADR-032 §F
- [x] 2. cosign y shellcheck en esta máquina, con el checksum comprobado
- [x] 3. H4: el ensayo exige la firma, o `NUCLEO_ENSAYO_SIN_FIRMA=1` y lo dice
- [x] 4. G45: `scripts/tercero-supresion.sh`, sin red, en el ensayo, la compuerta y el CI
- [x] 5. shellcheck en todos los `scripts/*.sh`, y el job `scripts` del CI
- [x] 6. Cierre: tabla de la revisión, CHANGELOG, notas, compuerta y ensayo con cosign

## Sprint 21 — la revisión del 2026-10-14, y v0.4.0-alpha lista para etiquetar
- [x] 0. La revisión externa del 2026-10-14, versionada tal cual con su procedencia
- [x] 1. H8: el ensayo autentica `checksums.txt` antes de usarlo; `scripts/test-ensayo-orden.sh`
      fija el orden sin red (y H4, que no tenía test)
- [x] 2. H9: `tercero-supresion.sh` de verdad sin red (`GOPROXY=off`, `NUCLEO_BIN`)
- [x] 3. H10: los bordes de Windows en el test de la consola de verdad
- [x] 4. El ejemplo con una sola política y `@nucleoledger/verify` 0.4.0-alpha.0 de npm
- [x] 5. El ensayo verifica también con el paquete 0.4.0-alpha.0 del registro
- [x] 6. Documentación: notas del release, RELEASING, versión de Go en CLAUDE/AGENTS
- [x] 7. Cierre: tabla de la revisión, compuerta y ensayo con cosign

## Sprint 22 — documentación vigente veraz antes de etiquetar v0.4.0-alpha
- [x] 1. Auditoría de los documentos vigentes contra GARANTIAS, tags, tests y ficheros
- [x] 2. SECURITY «Out of scope» sin las dos viñetas falsas (G4, G15), cada límite con su Lnn (L22 nuevo)
- [x] 3. README «Status», rondas contadas, recompilación hasta v0.3.1-alpha, lo de v0.4
- [x] 4. PLAN y TODO con el estado real; AUTHORS con lo que se firma de verdad
- [x] 5. La guardia: `cmd/nucleo/docs_vigentes_test.go` y el paso de RELEASING antes del tag

## Sprint 22b — las decisiones del dev antes del tag
- [x] 1. La revisión externa del 2026-10-17, versionada tal cual con su procedencia
- [x] 2. README «Security & audits» y exploits estrechados a lo comprobable; el testigo, sin
      operador todavía (notas y CHANGELOG); SECURITY remite a `docs/revision-externa-*`
- [x] 3. El checklist «Antes del tag» contra el HEAD final; CHANGELOG con la fecha del tag

### P2 del Sprint 22, para después
- [x] `SECURITY.md` «No external audit yet»: las revisiones están en los ADR **y** en
      `docs/revision-externa-*`; nombrar los dos sitios

## Cierre de v0.4.0-alpha (lo hace el dev)
- [x] Etiquetar `v0.4.0-alpha` (firmado con SSH) y hacer push; el release lo crea el CI
      (run 39047178630, en verde)
- [x] Verificar el release desde un directorio limpio y completar la línea PENDIENTE de
      `docs/releases/v0.4.0-alpha.md` y la tabla de RELEASING (Sprint 23, 2026-10-17)
- [x] Aplicar las notas (`gh release edit v0.4.0-alpha --notes-file
      docs/releases/v0.4.0-alpha.md`) y publicar el borrador — publicado por el dev como
      pre-release el 2026-10-17 (19:16:30 UTC)
- [ ] Volver a aplicar las notas, con el ancla del CHANGELOG corregida en main (Sprint 24):
      el mismo `gh release edit`; no toca los artefactos

## Sprint 24 — lo que dejó el release de v0.4.0-alpha, y `nucleo version`
- [x] 1. El ancla rota de las notas de v0.4.0-alpha, y su guardia en `docs_vigentes_test.go`
- [x] 2. RELEASING: la receta de la procedencia SLSA (`gh attestation verify`)
- [x] 3. `nucleo version`, y la reproducibilidad con los tres `-X` comprobada
- [x] 4. TODO al día tras la publicación de v0.4.0-alpha

## Sprint 25 — la firma ML-DSA-44 se emite, y ningún verificador publicado la comprueba
- [x] 1. GARANTIAS: G23 dice solo lo que fijan sus tests (se emite, y no rompe a los
      verificadores C2SP); L23 nuevo; L14 sin «protege»
- [x] 2. README: «emitted as an additional signature; no shipped verifier checks it yet»,
      con enlace a L23, y fuera «post-quantum hygiene»
- [x] 3. SECURITY «Out of scope» cita L23
- [x] 4. El ADR candidato, anotado aquí y en PLAN

## Sprint 26 — diseño, sin código: ADR-033 y ADR-034 propuestos, una sola subida de la política
- [x] 0. CONCEPTO: enmienda a la vista, la ML-DSA-44 se emite y nadie la comprueba; el
      candidato pasa a llamarse ADR-034
- [x] 1. ADR-033 PROPUESTO: la rotación de `erasureKey` (`retiredErasureKeys`, corte por
      índice del evento), con el plan conjunto
- [x] 2. ADR-034 PROPUESTO: verificar la ML-DSA-44 del log (`logMLDSAKey`), con el mismo plan

## Sprint 27 — ADR-033 y ADR-034 ACEPTADOS; el exploit del recibo de ADR-017, como test
- [x] 1. ADR-033 y ADR-034 ACEPTADOS: «Decisiones del dev (2026-10-18)» en cada uno, y cada
      pregunta abierta del plan conjunto con su respuesta
- [x] 2. TODO y PLAN: los dos ADR aceptados, y su implementación como los sprints de la 0.5
- [x] 3. El recibo del bloque firmado por una clave ajena, bajo el checkpoint real (ADR-017):
      vector del oráculo y rechazo en Go, TS, PHP y la página; GARANTIAS y README

## Sprint 28 — la 0.5: Sprint A completo y Sprint B sin ML-DSA
- [x] 1. PROTOCOL 0.8-draft: §3.2 (`retiredErasureKeys`, `logMLDSAKey`), §3.3 (la línea
      ML-DSA-44 y `logMLDSA`), §5.1 (claves retiradas, regularización) y la nota de cabecera
- [x] 2. Vectores de política 0.8-draft (58), marcados «exigen 0.8» en los tests
- [x] 3. Vectores de supresión: la segunda clave y `rotacion.json` (16 casos)

## Sprint 29 — el resto del Sprint B: ML-DSA-44 desde OpenSSL y el ACVP
- [x] 0. Enmienda a ADR-033 §C: la regularización sí cambia un veredicto sin `retiredErasureKeys`
- [x] 1. OpenSSL 3.5.9 con sha256 y firma PGP comprobados (huella de dos fuentes); RELEASING
- [x] 2. `mldsa/`, el subconjunto del ACVP, los recibos ML-DSA y el cruce de Go; ADR-024
- [x] 3. El job `mldsa-vectores` del CI y la compuerta

## Sprint 30 — la 0.5, Sprint C1: ADR-033 en Go
- [x] 0. AUTHORS: los tags por regla; `scripts/autores.sh` en la compuerta (las cuatro identidades)
- [x] 1. `internal/policy`: `retiredErasureKeys` y `logMLDSAKey`; los vectores 0.8 en Go, con su motivo
- [x] 2. `internal/erasure`: `Check` con la clave actual y las retiradas dentro de su corte
- [x] 3. `internal/reconcile`: la regularización, la clave en `erased`; mutaciones 2, 4 y desde
- [x] 4. CLI: `authorize` rechaza una clave retirada; `sync` imprime el fragmento de rotación
- [x] 5. Compatibilidad con una política 0.7: todo igual salvo la regularización
- [x] 6. CLI-JSON, GARANTIAS (G47–G49, L21), ARQUITECTURA; README, OPERACION §3 y ensayo al Sprint E

## Sprint 31 — la 0.5, Sprint C2: ADR-034 en Go, y tres cierres del C1
- [x] 0a. Fuzz diferencial de la política: el Parse de hoy frente al de v0.4.0-alpha
      (`FuzzPoliticaFrenteAV04`, en el job fuzz del CI)
- [x] 0b. `erase` avisa, antes de sellar, de que regularizar es ratificar (`regularizes`)
- [x] 0c. `scripts/autores.sh` compara sha256 de las identidades, no el texto
- [x] 1. El ACVP con contexto: los 14 casos ML-DSA-44 puros, grupo aparte (Go y OpenSSL = NIST)
- [x] 2. La verificación ML-DSA-44 en `internal/proof` y `internal/receipt`; `LogMLDSA`; tres mutaciones
- [x] 3. La CLI: la apertura coteja `logMLDSAKey` (seal, sync, receipt, erase); `sync` la imprime siempre
- [x] 4. `nucleo verify-receipt` (0 vale, 2 no, 1 uso; todos los vectores con el veredicto de Go)
- [x] 5. Compatibilidad con una política sin `logMLDSAKey` (4677 casos contra el código de v0.4.0-alpha), y el diferencial
- [x] 6. CLI-JSON, GARANTIAS (G23, G50–G54, L23; L14 igual salvo su remisión a L23),
      ADR-034 (Implementación), PLAN y TODO; README al Sprint E

## Sprint 32 — la 0.5, Sprint D: TypeScript, PHP y la página con los dos miembros 0.8-draft
- [x] 0a. `erase` y `reconcile` coinciden en qué se regulariza (mutación: la condición 4, ≥ → >)
- [x] 0b. `erase` coteja `logMLDSAKey` antes de sellar, con su test (G53)
- [x] 0c. README §License, docs/legal, CONTRIBUTING (Dependabot), PLAN (la 0.8-draft
      congelada) y PROTOCOL §7 diferido y no normativo en 0.x
- [x] 1. Vector `invalido-mldsa-fijada-mide-2419` (generar.py y OpenSSL; nada más cambia)
- [x] 2. TypeScript: los dos miembros con el motivo de Go; la línea ML-DSA sin verificarla
- [x] 3. PHP: lo mismo
- [x] 4. La página: los tres estados; «presente, NO verificada», sin ✔
- [x] 5. El diferencial con los 0.8-draft, la escena re-firmada con ML-DSA y la divergencia
      declarada, con la longitud comprobada por el arnés; cuatro mutaciones
- [x] 6. GARANTIAS (G8, G23, G47, G50, G55–G57, L14, L18, L23), ADR-034, READMEs de los SDK,
      CHANGELOG (Breaking), PLAN y TODO

## Sprint 33 — la 0.5, E1: documentación de operación, ensayos y el SDK listo para publicar
- [x] 1. Ensayos: `tercero-supresion.sh` rota la clave con el fragmento de `sync` (el
      tercero elige la clave por el índice; anterior al corte, autorizada; posterior, no;
      la clave nueva la regulariza) y `ensayo-actualizacion.sh` desde v0.4.0-alpha
      (`logMLDSAKey` en `sync --json`; el recibo de v0.4.0-alpha, `"verified"` con la clave
      y `"present-unverified"` sin ella; código 2 con la ML-DSA alterada); once mutaciones.
      El ensayo de actualización sigue fuera de la compuerta: necesita red
- [x] 2. OPERACION: §3 rotar y comprobar la política nueva; «Regularizar»; §2 «Contrapartes
      en el SDK 0.4»; suprimir no es anular
- [x] 3. README: la ML-DSA-44 desde 0.5.0-alpha, `verify-receipt`, `erasure-key`, rotar,
      regularizar, supresión ≠ anulación, las cifras del diferencial; ADR-034 sin «Pendiente»
- [x] 4. ADR-033: enmienda fechada de la implementación
- [x] 5. SDK 0.5.0-alpha.0 (package.json y lockfile), CHANGELOG «Added» con la API nueva,
      `npm pack --dry-run` (sin publicar)
- [x] 6. GARANTIAS (G58, G59; G23, G45, L14, L23 como el README), PLAN y TODO

## La 0.5: implementación de ADR-033 y ADR-034 (sprints futuros, en este orden)
La 0.5 se publica solo con los dos implementados (decisión 10). El plan conjunto de los dos ADR
es el detalle; aquí, un sprint por paso, cada uno con la compuerta en verde.
- [x] **Sprint A — PROTOCOL 0.8-draft** (Sprint 28, por instrucción del dev): `retiredErasureKeys` y
      `logMLDSAKey` en §3.2, la regla ML-DSA en §3.3, las claves retiradas y la regularización
      en §5.1, con la nota de cabecera de la subida
- [x] **Sprint B — los vectores, antes que el código** — Sprints 28 y 29:
  - [x] `policy/` (los dos miembros, con el array `[{key, until}]` rechazado; llevan
        `"requires": "0.8-draft"` y los lectores 0.7-draft los rechazan como miembro
        desconocido hasta los Sprints C y D)
  - [x] `erasure/` (la segunda clave y `rotacion.json`, con las filas de la regularización)
  - [x] Sprint 29: OpenSSL 3.5.9 instalado con su sha256 y su firma PGP
        (`scripts/instala-openssl.sh`), `mldsa/` (15 casos) y los seis recibos ML-DSA desde
        él, más el subconjunto sigVer del ACVP (1 caso con el filtro de contexto vacío); el
        cruce Go ↔ OpenSSL ↔ NIST en `internal/checkpoint`; ADR-024 enmendado y
        `material/mldsa.json` fuera; el job `mldsa-vectores` y la compuerta (opción b)
- [x] **Sprint C1 — Go, ADR-033** (Sprint 30): `internal/policy` (los dos miembros; el motivo
      de cada vector), `internal/erasure` y `internal/reconcile` (claves retiradas,
      `TestClaveRetiradaDespuesDelCorteNoCuenta`, la regularización y
      `TestSupresionNoAutorizadaRegularizada`); la CLI: el fragmento de `retiredErasureKeys` en
      `sync` (`erasure_rotation` en `--json`), `erasure-key authorize` que rechaza una clave
      retirada, `reconcile --json` con la clave y `regularized`; CLI-JSON, GARANTIAS (G47–G49,
      L21) y ARQUITECTURA
- [x] **Sprint C2 — Go, ADR-034** (Sprint 31): `internal/proof` (ML-DSA con `crypto/mldsa`,
      `LogMLDSA`, el key ID contra hashlib, tres mutaciones); `sync` imprime `logMLDSAKey`
      siempre; la apertura la coteja donde abre la identidad; `nucleo verify-receipt`; la
      compatibilidad con v0.4.0-alpha sin la clave; CLI-JSON y GARANTIAS (G50–G54, L23)
- [x] **Sprint D — TypeScript, PHP y la página** (Sprint 32): los dos miembros en el parser,
      con el motivo de Go; `logMLDSA` con `"present-unverified"` (opción B), la línea y sus
      2420 bytes exigidos; la página con los tres estados; el diferencial con los siete
      recibos 0.8-draft y la divergencia declarada; G23, L23, L14 y G55–G57
- [x] **Sprint E1 — documentación y ensayos** (Sprint 33): GARANTIAS (L14, L23, G58, G59);
      OPERACION §3 (rotar con el fragmento de `sync`), «Regularizar» y las contrapartes en el
      SDK 0.4; README (rotación, regularización, ML-DSA, `verify-receipt`, supresión ≠
      anulación); `tercero-supresion.sh` con la clave retirada y `ensayo-actualizacion.sh`
      desde v0.4.0-alpha; el SDK a 0.5.0-alpha.0, sin publicar
- [x] **Sprint E2 — el ejemplo, la versión y el tag** (Sprint 34):
  - [x] 1. La evidencia del SDK 0.5.0-alpha.0 publicado en RELEASING, reconstruido byte a byte
  - [x] 2. `examples/erp-node` al SDK 0.5.0-alpha.0, fijado por versión exacta y por hash; la
        política de `sync` se guarda entera y el demo enseña `logMLDSA` `"present-unverified"`
        con su motivo
  - [x] 3. `ensayo-actualizacion.sh` en verde contra el HEAD final (58b49e6, desde v0.4.0-alpha
        con cosign; `test-ensayo-orden.sh` también)
  - [x] 4. La cabecera del README («Status»), el estado de TODO, la entrada del CHANGELOG
        0.5.0-alpha, SECURITY «Out of scope» como L23, y las notas del release con su PENDIENTE
- [x] **Publicación del SDK** (el dev): `vsdk-0.5.0-alpha.0`, `latest` y `alpha` (RELEASING)
- [x] **Publicación del binario** (el dev): el tag `v0.5.0-alpha` (commit `cdc36c4`)

## Cierre de v0.5.0-alpha (lo hace el dev)
- [x] Etiquetar `v0.5.0-alpha` (firmado con SSH) y hacer push; el release lo crea el CI
      (run 44233203322, en verde, 10m10s)
- [x] Verificar el release desde un directorio limpio (las dos recetas de cosign, sha256, la
      procedencia SLSA), recompilar el binario linux/amd64 desde el tag, y completar la línea
      PENDIENTE de `docs/releases/v0.5.0-alpha.md` y la tabla de RELEASING (Sprint 35,
      2026-11-17)
- [x] Aplicar las notas (`gh release edit v0.5.0-alpha --notes-file
      docs/releases/v0.5.0-alpha.md`) y publicar el borrador — publicado como pre-release el
      2026-11-19 (02:18:30 UTC), con las notas de main (Sprint 35b)
- [x] L23 y G8 de GARANTIAS sin «hasta que se publique» / «sin publicar» (Sprint 35)

## Cierre de v0.6.0-alpha (lo hace el dev)
- [x] Preparación (Sprint 41): el SDK 0.6.0-alpha.0 verificado y reconstruido byte a byte, el
      ejemplo en él, los dos ensayos y el orden en verde, CHANGELOG `[0.6.0-alpha]`, README y
      PROTOCOL sin «unreleased», ADR-035 «publicada en v0.6.0-alpha», notas con su PENDIENTE
- [x] Etiquetar `v0.6.0-alpha` (firmado con SSH, sobre `281d6c2`) y hacer push; el release lo
      creó el CI (run 45763694062, en verde)
- [x] Verificar el release desde un directorio limpio (las dos recetas de cosign, sha256, la
      procedencia SLSA, `nucleo version`), recompilar el binario linux/amd64 desde el tag, un
      recibo del binario descargado con el SDK 0.6 de npm y con `verify-receipt`, y un `void`
      y un `reconcile` con ese binario; completar la línea PENDIENTE de
      `docs/releases/v0.6.0-alpha.md` y la tabla de RELEASING (Sprint 42, 2026-11-26; la
      evidencia la generó Claude Code, por encargo del dev)
- [x] Aplicar las notas (`gh release edit v0.6.0-alpha --notes-file
      docs/releases/v0.6.0-alpha.md`) y publicar el borrador — publicado como pre-release el
      2026-11-26 (06:12:26 UTC)
- [x] La fecha del CHANGELOG se queda en la del commit etiquetado (2026-11-25): `1a44ead` la
      cambió en main y se revirtió

## Cierre de v0.7.0-alpha (lo hace el dev)
- [x] El SDK 0.7.0-alpha.0: tag `vsdk-0.7.0-alpha.0` firmado con SSH sobre `e5177d5`, publicado
      por el CI (run 51496985813) el 2026-12-24; reconstruido byte a byte (sha1 `d89d1c11…`),
      `npm audit signatures` en verde
- [x] `npm dist-tag add @nucleoledger/verify@0.7.0-alpha.0 alpha` (pide la 2FA del dev): hecho el
      2026-12-24; `latest` y `alpha` en 0.7.0-alpha.0
- [x] Preparación (Sprint 50, etapa B): el ejemplo en el SDK 0.7, los ensayos desde v0.6.0-alpha
      y v0.5.0-alpha y el de la anulación en verde, CHANGELOG `[0.7.0-alpha]`, README y PROTOCOL
      sin «unreleased», ADR-036 «publicada en v0.7.0-alpha», notas con su PENDIENTE
- [x] Etiquetar `v0.7.0-alpha` (firmado con SSH) y hacer push; el release lo crea el CI: tag sobre
      `3f48f47`, borrador del run 51515960957. Un primer tag sin firma (falló la passphrase) se
      subió y su run se canceló antes de goreleaser; se borró y se recreó firmado (RELEASING)
- [x] Verificar el release (las dos recetas de cosign, sha256, la procedencia SLSA, `nucleo
      version`), recompilar linux/amd64 desde el tag, probar el binario descargado (SDK 0.7 de
      npm, `verify-receipt` con `--expect-fingerprint` buena y mala, `void`, `reconcile`), y
      completar la línea PENDIENTE de `docs/releases/v0.7.0-alpha.md` y la tabla de RELEASING:
      2026-12-24, todo en verde; binario linux/amd64 `6d4501b6…` byte a byte
- [x] Aplicar las notas (`gh release edit v0.7.0-alpha --notes-file
      docs/releases/v0.7.0-alpha.md`) y publicar el borrador como pre-release: 2026-12-24 12:35:12 UTC;
      el release público verifica con cosign y da el mismo sha256 que el borrador
- [x] La fecha del CHANGELOG se queda en la del commit etiquetado (2026-12-23)
- [ ] Después del release: la PR #13 de Dependabot (sqlite 1.64.0, x/crypto 0.61), mejor ya
      con sqlite 1.64.1 o posterior y el ensayo de actualización. Mirada el 2026-12-24: su CI en
      verde en las tres plataformas; 1.64.1 aún no existe en el proxy; el «context canceled» de
      1.64.0 no alcanza a `internal/store`, que no usa contextos con plazo. Al fusionar: NOTICE
      (sqlite, x/crypto, x/mod, x/sys, x/term) y el ensayo de actualización

## Mantenimiento
- [x] **Acciones con Node 24 en `release.yml`, y la cadena de suministro de los workflows**
      (Sprint 43): las 34 `uses:` fijadas por SHA; goreleaser-action v7.3.0, cosign-installer
      v4.1.4 y attest-build-provenance v4.2.2; goreleaser exacto (`v2.20.3`, antes `~> v2`);
      `persist-credentials: false` y `timeout-minutes`; el job `workflows` (actionlint y
      zizmor); `release-snapshot.yml` con `scripts/workflows-coinciden.sh`; `dependabot.yml`
      semanal con 7 días de cooldown; G67. cosign-installer v4 y attest v4 los prueba el
      próximo release (necesitan el OIDC de un tag)
- [ ] **cosign 3 en el release**: decisión aparte, no actualización. Con 3.1.3, `sign-blob`
      con `--output-signature` y `--output-certificate` sin `--bundle` falla, y la primera firma
      de `.goreleaser.yaml` es esa; pasar a cosign 3 es publicar solo el bundle y dejar de
      publicar `.sig`/`.pem`, que es lo que verifica quien sigue la receta anterior de
      RELEASING. El comentario de `release.yml` lo explica
- [ ] **Node y PHP exactos en el CI**: `sdk/ts/.nvmrc` dice `22` y el job `diferencial` pide
      PHP `'8.3'`: flotan dentro de su línea. Fijarlos a una versión exacta es decidir quién la
      sube (Dependabot no mira `.nvmrc`)
- [x] **Dependencias al día y CI robusto** (Sprint 44): curl con `--retry` en las descargas
      del CI (el run #116 cayó por un 504); `ci.yml` en push solo a `main` y a los tags, más
      `pull_request` (Dependabot lanzaba dos runs por push); la PR #4 de Go en main con el
      ensayo v0.5.0-alpha → HEAD en verde (sqlite 1.62); en lugar de la PR #5: jsdom 31.0.1
      y mermaid 12.3.0, vitest 5.1.1, esbuild 0.28.2 con el bundle regenerado (dos `s;`,
      equivalentes) y TypeScript 7.0.2 (`dist/` idéntico byte a byte al de 5.7.3)
- [x] **`ci.yml` sin tags** (Sprint 45): el CI en un tag no bloquea el release; RELEASING
      exige ahora, en «Antes del tag», el CI en verde sobre ese commit. Fuera la excepción de
      cache-poisoning de `zizmor.yml`: queda solo la de adhoc-packages
- [ ] **El override `vite: ^7` de `sdk/ts`**: existía porque vite 8 pide esbuild ≥ 0.27 y el
      bundle iba con 0.25.0. Con esbuild 0.28.2 ya no hace falta por eso; pasar el runner de
      tests a vite 8 es una decisión aparte (`sdk/ts/README.md`)

## Después de la 0.5 (en este orden; la congelación de la 0.8-draft terminó al publicar v0.5.0-alpha, y el próximo cambio de protocolo entra solo por ADR-035)
- [ ] **ADR-035: eventos `issued`/`voided`** —la anulación del SRI, primero—: anular una
      factura es un evento nuevo que deja verificable la emisión, no una supresión (L18).
      Toca el protocolo: ADR antes que código
  - [x] Sprint 36: la investigación de la norma (`docs/investigacion/sri-anulacion-2026-11.md`),
        ADR-035 **PROPUESTA** (`nucleo.void.v1`, firmado por el tenant, sin disculpar
        hallazgos), PROTOCOL §5.2 propuesto (0.9-draft, no normativo), L24 propuesto y el plan
        de vectores
  - [x] Sprint 37: ADR-035 **ACEPTADA** (2026-11-23) con los ajustes A1 (`voided` siempre
        array) y A2 (`--block` es el camino principal) y las nueve preguntas contestadas;
        PROTOCOL 0.9-draft, §5.2 normativo y pendiente de implementación; L24 aceptado, sin
        tests todavía; los vectores en `testdata/vectors/void/`, calculados fuera del código.
        Lo SIN CONFIRMAR no cambia el diseño y queda como seguimiento con un contador
  - [x] Sprint 38: la implementación, sin publicar. `internal/void` (payload, `payload_cid`
        estricto con `FuzzCidAnulacion` en el job de fuzz, R1–R6); `internal/reconcile`
        (`voided` siempre array, «anulación inválida», «anulación repetida», «evento de Núcleo
        desconocido»; los 23 escenarios de `testdata/vectors/void/reconcile.json` en verde);
        `nucleo void --block N | --payload F`; el recibo `valido-anulacion` (Go, TS, PHP, la
        página y v0.4.0-alpha lo aceptan; 0 divergencias en el diferencial); CLI-JSON con
        `valido-void`; GARANTIAS G60–G65 y L24 con sus tests; ARQUITECTURA; OPERACION §6;
        README; CHANGELOG `[Unreleased]`; `tercero-anulacion.sh` (compuerta y CI) y
        `ensayo-anulacion-compat.sh` (ritual de RELEASING, en verde contra v0.5.0-alpha). Ocho
        mutaciones, todas detectadas
  - [x] El estado de ADR-035 dice «implementada en `main` (Sprint 38), sin publicar» (Sprint
        38b, con instrucción del dev)
  - [ ] Después: el `Sealer` de PHP envuelve `void` (decisión 7 del dev, segunda entrega)
- [x] **H1 de la revisión del 2026-11-25** (`docs/revision-externa-modelo-2026-11-25.md`): dos
      `nucleo void --block N` concurrentes sellaban dos anulaciones. Cerrado en `ce38c80` (Sprint
      40): R6 dentro del reintento de sellado; G62 con sus dos tests de carrera
- [x] **Sprint 38b: base64 canónico en los tres verificadores** (hallazgo de `FuzzParseProof`,
      ci #104). Una sola regla —alfabeto, longitud %4, relleno, bits a cero, ningún espacio en
      blanco, re-codificación igual—: `checkpoint.DecodeBase64Canonical` (y `CheckSigLines`
      antes de `note.Open`) en Go, `base64Canonical` en TS y la página, `Bytes::base64Canonical`
      en PHP. Veinte vectores `invalido-b64-*` con el mismo motivo en los tres; el diferencial
      con un espacio en blanco en medio de cada línea base64 (0 divergencias); G66; PROTOCOL
      §3.1 lo aclara. Ningún recibo completo era maleable en v0.5.0-alpha: comprobado con los
      verificadores de antes del arreglo y con el de Go de v0.4.0-alpha
- [x] **Huella SHA-256 de la política (JCS)** en `sync` y en `verify-receipt`, para cotejarla
      con la del contrato: operativiza L21 sin tocar ningún formato de cable. ADR-036 antes que
      código
  - [x] Sprint 45: ADR-036 **PROPUESTA** (2026-12-02): SHA-256 con la etiqueta
        `nucleoledger.com/policy-fingerprint@v1` sobre la JCS de la política leída por el
        parser estricto; 64 cifras en 8×8 y sin forma corta; `nucleo policy fingerprint` y
        `policy canonical`, `sync`, `verify-receipt`, TS, PHP y la página; el plan de vectores.
        PROTOCOL §3.4 propuesta (no normativa); la fila de §3.2 de GARANTIAS remite a ella
  - [x] Sprint 46: ADR-036 **ACEPTADA** (2026-12-02), con las decisiones del dev: el anexo
        firmado con la firma electrónica del emisor como canal; la huella esperada (página con
        `#huella=`, sin `localStorage`; `verify-receipt --expect-fingerprint`;
        `expectedPolicyFingerprint` en TS y PHP; motivo `policy_fingerprint_mismatch`; lo
        tecleado, normalizado); `reconcile` la imprime; la huella sale siempre de la JCS del
        árbol validado. PROTOCOL 0.10-draft, §3.4 normativa y pendiente de implementación
  - [x] Sprint 46: los vectores en `testdata/vectors/policy-fingerprint/`, calculados fuera del
        código, con su `generar.py --check` en la compuerta: 47 casos de huella (las 22
        válidas de `policy/`, 12 de invariancia —el orden UTF-16 de U+1F600 y U+FF61
        incluido—, 7 de un miembro cambiado, 6 inválidas sin huella y la separación de
        dominio) y 17 de normalización de lo tecleado
  - [x] Sprint 47: la implementación —Go, TS, PHP, la página, el diferencial con la huella—,
        OPERACION (el anexo y la rotación), el TUTORIAL y las garantías con sus tests (G68–G70).
        Antes, la enmienda de los separadores (U+0020, U+0009, U+000A, U+000D, U+00A0, U+202F).
        Los `--check` de `void/` y `policy-fingerprint/`, también en el CI. Sin publicar: el
        próximo SDK es una versión menor y el binario, v0.7.0-alpha
  - [x] Sprint 47b: la página, tres arreglos de la huella antes de la v0.7 —ningún grupo de 8
        cifras se parte entre líneas; «NO coincide» con las dos huellas alineadas y el primer
        grupo distinto resaltado y dicho con palabras; y una sola línea en lugar de la tabla y
        los relojes—
  - [x] Sprint 48: una sola política por verificación (enmienda de ADR-036 del 2026-12-09,
        G71), el mínimo de PHP honesto y la tabla a 390 px. Cierra la pista de la revisión
        incompleta del 2026-12-07 (`docs/revision-externa-modelo-2026-12-07.md`)
    - [x] TS: `parsePolicyText`/`validatePolicy` devuelven la `Policy` congelada en
          profundidad; interfaz `readonly` (variante A)
    - [x] TS: `verifyReceipt` verifica y da la huella de una sola instantánea, tomada antes
          del primer `await` (variante B)
    - [x] PHP: propiedades de `Policy` `readonly`, una sola conversión en `Verifier::verify`;
          mínimo PHP 8.1 (README, NOTICE, `ci-php-listo.php`), que el código ya exigía desde
          v0.2.0-alpha por `array_is_list`
    - [x] CI: job `sdk-php-minima`, la suite de PHP en 8.1
    - [x] Go: comprobado sin cambio; test de que la huella y `ProofPolicy` salen del mismo `File`
    - [x] G71, enmienda de ADR-036, CHANGELOG y registro de la revisión del 2026-12-07
    - [x] La página: la tabla del recibo no parte palabras ni fechas a 390 px
    - [ ] Candidatas, sin cambiar: las demás clases del SDK de PHP con propiedades públicas
          mutables (`Checkpoint`, `Cosignature`, `Note`, `Proof`, `Receipt`, `Result`,
          `SealError`, `SealResult`, `VerifyError`)
  - [x] Sprint 49: los hallazgos de las revisiones A y B del 2026-12-09
        (`docs/revision-externa-modelo-2026-12-09-{a,b}.md`) y el fallo real del Sealer que
        destapó `sdk-php-minima`
    - [x] PHP: el código de salida del Sealer sale de `proc_get_status`, no de `proc_close`
          (PHP 8.1/8.2 en POSIX; desde v0.2.0-alpha)
    - [x] CI: `sdk-php-minima` sella de punta a punta con el binario (`NUCLEO_BIN`)
    - [x] TS y PHP: sin huella no hay `policy_fingerprint_mismatch` (B-H7)
    - [x] CLI: el «no coincide» manda sobre la falta de `signerKey` (B-H8)
    - [x] PHP: la huella tecleada exige UTF-8 válido (B-H4); `fromArray` con un testigo
          `"0"` (B-N1)
    - [x] Vectores: los escapes de la JCS (47 → 51), con las mutaciones de PHP y TS (B-H1)
    - [x] `f05812c5…` rechazada como huella esperada; la receta falla si falla la JCS (B-H3)
    - [x] La página: solo el campo vacío es «sin huella»; cambiar una entrada borra el
          veredicto; contador de generación (A-H1/A-H2 = B-H5/B-H6); tests de la interfaz
    - [x] `sync` con una propuesta inválida: no se reproduce, la apertura lo impide (test)
    - [x] G68–G70, enmienda de ADR-036 del 2026-12-10, CHANGELOG, las dos revisiones, README
    - [x] PROTOCOL §3.4 exige el rechazo de `f05812c5…` (Sprint 50; en el 49 quedó solo en la
          enmienda de ADR-036)
    - [ ] Candidata: el script de Python de la ADR no aplica las reglas de §3.2 que no son de
          JCS; la ADR lo dice («de una política YA válida»)
- [ ] **El Sealer PHP rechaza rutas relativas del binario**

## Después del release de v0.4.0-alpha
- [x] El exploit del recibo de ADR-017 (un bloque firmado por una clave ajena, bajo el
      checkpoint real) como test de regresión en Go, TypeScript, PHP y la página: hecho en el
      Sprint 27 (vector `invalido-bloque-de-clave-ajena`); el README ya no lo exceptúa
- [ ] G46: las cuatro órdenes que `comillas_shell_test.go` reconstruye con `printf` (`init` y
      el ledger que no existe en `env.go`, `restore --new-passphrase` en `env.go` y
      `backup.go`, `backup` en `init.go`), capturarlas de la salida real de la CLI
- [ ] `release.yml`: `-timeout` explícito en su `go test`, como `ci.yml` y la compuerta. Es
      configuración de release: decisión del dev

## Pendiente de producto
- [x] **Sealer PHP** — Sprint 8 (ADR-021): verificador nativo y sellador envoltorio.
- [ ] **Producto-testigo.** Sin testigos que el emisor no controle, el tiempo
      demostrable no existe para una pyme. Testigo mutuo entre instalaciones, o
      un tercero con incentivo (contador, certificadora, colegio de abogados).
      El software ya está (Sprint 15: varios logs, retirada, testigo mutuo y el kit
      del operador); lo que falta no es código: que alguien de fuera lo opere.
- [x] **Verificar recibos ajenos desde la CLI** (ADR-034, decisión 8): `nucleo verify-receipt`,
      hecho en el Sprint 31 (C2) y publicado en v0.5.0-alpha (2026-11-19).
- [x] **ADR-033, rotación de erasureKey**: `retiredErasureKeys` (clave → corte) en la política,
      para que rotar no invalide las supresiones históricas, y la regularización con la clave
      nueva. Go en el Sprint 30 (G47–G49), TS y PHP leen el miembro desde el 32 (G55), operación
      y ensayo en el 33 (G58). Publicado en v0.5.0-alpha.
- [x] **ADR-034, verificar ML-DSA-44**: `logMLDSAKey` en la política. Go la verifica con
      `crypto/mldsa` (Sprint 31: G50–G53); TS, PHP y la página dicen `"present-unverified"`
      (opción B, Sprint 32: G55–G57). Publicado en v0.5.0-alpha. El límite que queda es L23.
- [x] **Anulación de facturas** (antes «eventos `issued`/`voided`»): ADR-035, el evento
      `nucleo.void.v1` y `nucleo void`; `reconcile` la lista en `voided` y la sigue
      reconciliando. No hay evento `issued`: la emisión ya es el bloque de la factura. Publicado
      en v0.6.0-alpha (2026-11-26).

## Fuera de alcance hasta nuevo aviso
- **Dual-license con texto y precio** — decisión de negocio del dev, no de ingeniería.
- **Auditoría humana pagada** — cuando haya ingresos. Hasta entonces el README
  dice, en su primera frase, que no hay auditoría profesional, y eso no se maquilla.
- **HSM** — v1 es software-only. Documentado como límite, no como pendiente.
