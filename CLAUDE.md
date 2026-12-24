# CLAUDE.md — Contexto para agentes (Claude Code / OpenCode)

# 🚀 STACK & ARCHITECTURE
- **Lenguaje:** Go. Objetivo: **Go 1.27+** (por `crypto/mldsa` en stdlib). Versión local: la que fija `go.mod` (`toolchain`; con `GOTOOLCHAIN=auto`, `go` cambia a ella sola).
- **Módulo:** `github.com/nucleoledger/nucleo`
- **Producto:** binario CLI `nucleo` (implementado: init/seal/status/verify/receipt/reconcile/sync/witness/backup/restore, códigos de salida 0/1/2/3) + SDK TypeScript publicado en `sdk/ts` (`@nucleoledger/verify`) + SDK de PHP en `sdk/php` (verificador NATIVO, sellador ENVOLTORIO del binario; ADR-021). El daemon `nucleod` sigue sin existir y no está planificado para v1.
- **Sin Docker, sin base de datos externa, sin migraciones**: SQLite embebido (pure-Go, `modernc.org/sqlite`) append-only, con WAL y `synchronous=FULL`. Implementado en `internal/store`.
- **Sin despliegue**: esto es un producto de software (releases firmados con goreleaser + cosign keyless; ver `.goreleaser.yaml` y `docs/RELEASING.md`). Nunca hay servidores que tocar.
- **Criptografía fijada por `docs/PROTOCOL.md`** (normativo): JCS RFC 8785, Ed25519 sobre digest SHA-256, Merkle RFC 6962/9162, C2SP (checkpoint/cosignature/witness/proof/tiles), XChaCha20-Poly1305 + Argon2id, SLIP-0039. Compromisos HMAC-SHA-256 por tenant (el VRF, rechazado: ADR-012).

# 📁 PROJECT STRUCTURE MAP
```
nucleo/
├── cmd/
│   ├── nucleo/             # LA CLI. El producto. Aquí se trabaja.
│   ├── nucleo-demo/        # demo end-to-end del Sprint 1     [HISTÓRICO — no editar]
│   └── nucleo-poc{,2,3}/   # pruebas de concepto C2SP         [HISTÓRICO — no editar]
├── internal/
│   ├── jcs/                # RFC 8785 nativo + vectores oficiales        [ESTABLE — NO TOCAR]
│   ├── ledger/             # block.go (cadena firmada) + merkle.go        [ESTABLE — ampliar]
│   ├── keys/               # Ed25519 helpers                             [ESTABLE]
│   ├── store/              # SQLite append-only, apertura con atestación
│   ├── vault/              # Argon2id → KEK → DEK, XChaCha20-Poly1305, SLIP-0039
│   ├── identity/           # identidad del log y rotación
│   ├── checkpoint/         # notas firmadas C2SP + firma extra ML-DSA-44 (0xff)
│   ├── witness/            # testigo HTTP completo (c2sp.org/tlog-witness), varios logs (ADR-030)
│   ├── estricto/           # lector JSON estricto: la política y la config del testigo
│   ├── logsync/            # sincronización con testigo y detección de rollback
│   ├── proof/ receipt/     # tlog-proof y recibos verificables offline
│   ├── reconcile/          # comparar el sistema vivo contra lo sellado
│   ├── void/               # el evento de anulación nucleo.void.v1 y sus reglas R1–R6 (ADR-035)
│   ├── commit/             # compromisos HMAC-SHA-256 con subclave por tenant
│   └── integration/        # tests de extremo a extremo entre paquetes
├── examples/erp-node/      # ERP de ejemplo en Node: integración de extremo a extremo
├── profiles/ecuador/       # sri.factura.v1 y sas.acta.v1
├── sdk/ts/                 # @nucleoledger/verify — cero dependencias de runtime
├── sdk/php/                # verificador nativo + sellador envoltorio (sin composer)
├── web/verify/             # verificador HTML estático, sin red
├── deploy/witness/         # kit del operador del testigo: unidad systemd, Caddyfile, config, guía
├── scripts/                # compuerta.sh (LA compuerta, una orden), demo-criterio-exito.sh,
│                           # lint.sh (el del CI), ensayo-testigo-mutuo.sh, valida-kit-testigo.sh,
│                           # ensayo-actualizacion.sh (antes de etiquetar; necesita red)
│                           # tercero-supresion.sh (G45: «comprueba», sin Núcleo ni red; completo, con módulos en caché)
│                           # tercero-anulacion.sh (G64: lo mismo para una anulación, ADR-035)
│                           # ensayo-anulacion-compat.sh (v0.5.0-alpha ante una anulación; red; ritual de RELEASING)
│                           # test-ensayo-orden.sh (H8: el orden de las descargas del ensayo, sin red)
│                           # instala-openssl.sh (OpenSSL 3.5.9 para los vectores ML-DSA, con sha256 y PGP)
│                           # autores.sh (las identidades de git log = las cuatro de AUTHORS; compuerta, no CI)
│                           # workflows-coinciden.sh (release.yml y release-snapshot.yml: la misma goreleaser-action@SHA y la misma goreleaser exacta; compuerta y CI)
├── tools/mermaid/          # validador de los Mermaid de ARQUITECTURA (dev, con su lockfile)
├── docs/
│   ├── PROTOCOL.md         # LA LEY. Todo cambio de formato exige ADR + bump aquí
│   ├── adr/                # decisiones registradas (leer antes de diseñar nada)
│   ├── RELEASING.md        # publicar y verificar un release; config de npm
│   ├── TUTORIAL-es.md      # integrar en una hora, con salidas reales
│   ├── OPERACION.md        # operar sin llamar a nadie: testigo, política, llaves, hosting
│   ├── ARQUITECTURA.md     # el mapa del sistema, desde el código (lo vigila mapa_test.go)
│   ├── GARANTIAS.md        # cada garantía con su ADR y su test; los límites
│   ├── legal/              # índice para due diligence (NO texto legal); ver NOTICE y AUTHORS
│   └── CONCEPTO-v1.2-es.md # visión completa del proyecto
├── testdata/vectors/       # vectores compartidos Go↔TS  [NO MODIFICAR SIN ADR]
└── .github/workflows/      # ci.yml, release.yml, publish-npm.yml (no tocar sin instrucción)
```
La IA **lee** en `docs/` y `internal/`; **escribe** en `internal/`, `cmd/nucleo/`,
`profiles/`, `sdk/ts/`, `sdk/php/`, `examples/` y tests; **no toca**: `testdata/vectors/`,
`.github/`, `docs/PROTOCOL.md`, `docs/adr/`, ni los `cmd/nucleo-demo` y `cmd/nucleo-poc*`
(salvo instrucción explícita del dev).

# 🛡️ STRICT DEVELOPMENT RULES
- Trabajar en la rama actual (`git branch --show-current`). NO crear ramas ni cambiar de rama salvo instrucción explícita.
- ANTES de cualquier bloque de tareas: `git status` limpio. Si hay cambios sin commitear, DETENERSE y avisar.
- Tipado estricto e idiomático Go; `gofmt` obligatorio; identificadores en inglés, comentarios en español (estilo ya establecido).
- PROHIBIDO instalar dependencias nuevas sin aprobación explícita. Las únicas pre-aprobadas están listadas en `docs/CONCEPTO-v1.2-es.md` §10.
- PROHIBIDO tocar .env, secretos, credenciales, configuración de releases.
- **El bit de ejecución:** en `/mnt/c` git no ve los permisos (`core.filemode=false`), así que un
  script nuevo entra en el índice como 100644 y en un clon de Linux o macOS da «Permission
  denied» (le pasó a `compuerta.sh`, H7 del 2026-10-11). Todo script nuevo se registra con
  `git update-index --chmod=+x scripts/<nombre>.sh` después del `git add`. La compuerta lo
  comprueba en `scripts/*.sh` y falla con la orden exacta.
- **Regla criptográfica:** ningún código que firme, hashee o canonicalice se escribe sin su vector de prueba primero. Ningún cambio puede romper los vectores existentes: si un vector falla, el código está mal, no el vector.
- **Regla anti-circularidad:** todo valor golden (hashes, key IDs, firmas, bytes canónicos) se calcula FUERA del código bajo prueba (sha256sum, cómputo manual, implementación independiente). Un test que verifica una función usando esa misma función no verifica nada.
- **PROTOCOL.md manda:** si una tarea contradice el protocolo, DETENERSE y preguntar; el cambio de protocolo es decisión del dev vía ADR.
- **Regla de los mensajes:** ningún mensaje sugiere una acción sin que esa acción funcione en el entorno donde se imprime. Si el consejo depende del entorno, se comprueba antes de darlo (o se da otro). Dos sprints seguidos encontraron consejos imposibles de seguir: la receta de cron que fallaba dentro de un cron por no llevar `--passphrase-file` (Sprint 10) y el `chmod 600` de la clave del testigo en un sistema de ficheros que no guarda permisos (Sprint 11). Un consejo que no se puede obedecer es peor que no dar ninguno: manda a buscar el problema donde no está.
- No borrar comentarios ni código existente salvo que la tarea lo pida.
- REGLA DE CIERRE: tarea completa = `./scripts/compuerta.sh` en verde. Corre, con una orden, todo lo que antes se copiaba a mano: el bit de ejecución de los scripts, shellcheck (la versión del CI), gofmt, vet y tests `-race` con y sin `testhooks`, el lint con `./scripts/lint.sh` —nunca con un golangci-lint cualquiera: el 2026-10-09 eso dio «0 issues» en local y rojo en el CI—, el SDK de TS, la suite de PHP con el binario, el diferencial de los TRES verificadores, los vectores ML-DSA y los recibos contra OpenSSL 3.5.9 y el ACVP, los scripts de demo y del testigo, la comprobación del tercero (`tercero-supresion.sh`), el orden del ensayo (`test-ensayo-orden.sh`), el ejemplo y los Mermaid. Sale con 1 si falla cualquier paso. Necesita PHP con ext-sodium (`NUCLEO_PHP` si no es `php`) y OpenSSL 3.5.9 en `~/.local/opt` (`./scripts/instala-openssl.sh`). Tras cada tarea: 1 commit atómico descriptivo + marcar checkbox en TODO.md. Reversible con un solo `git revert`.
- PROHIBIDO `git push` — lo hace siempre el dev tras revisar.
- Tarea ambigua o riesgosa → DETENERSE y preguntar.

# ⚙️ RECURRENT COMMANDS & LOGS
```bash
./scripts/compuerta.sh         # LA compuerta completa; sale ≠ 0 si algo falla
NUCLEO_PHP="/ruta/php -d extension=sodium" ./scripts/compuerta.sh   # PHP en otro sitio
go build ./...                 # compilar todo
gofmt -l . && go vet ./...     # formato + análisis estático (salida vacía = OK)
./scripts/lint.sh              # el lint del CI: su golangci-lint y su Go, con y sin testhooks
go test ./... -race            # tests con detector de carreras
go test ./internal/jcs -run TestRFC8785Vector -v   # vectores oficiales JCS
go run ./cmd/nucleo-demo       # demo end-to-end (cadena + Merkle + 3 ataques)
go test -bench=. ./internal/store ./internal/vault  # benchmarks
./scripts/demo-criterio-exito.sh  # el criterio de éxito de la v1, de punta a punta
cd sdk/ts && npm test          # verificador TS contra los MISMOS vectores
php sdk/php/test/run.php       # verificador PHP contra los MISMOS vectores (ext-sodium)
cd examples/erp-node && npm run setup && npm run demo   # el ejemplo de integración, de punta a punta
```
No hay logs de servicio: la salida de la CLI y de los tests es el log.

Nota: AGENTS.md y CLAUDE.md son copias espejo; todo cambio se aplica en ambos.
