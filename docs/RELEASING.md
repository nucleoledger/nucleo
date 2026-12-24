# Releasing Núcleo

Este documento tiene dos mitades y las dos importan:

- **[Cómo se publica una versión](#publicar-una-versión)**, para quien mantiene el proyecto.
- **[Cómo se verifica una descarga](#verificar-una-descarga)**, para quien la usa.

La segunda es la que justifica la primera. Un proyecto que vende integridad
verificable y distribuye binarios que nadie puede comprobar estaría vendiendo
algo que él mismo no practica.

---

## Qué se firma, y con qué

Los binarios se compilan con [GoReleaser](https://goreleaser.com) y **el fichero
de checksums se firma con [cosign](https://github.com/sigstore/cosign) en modo
keyless**, desde el workflow de GitHub Actions.

*Keyless* significa que **no hay ninguna clave privada de firma**: ni guardada en
un secreto del repositorio, ni en el llavero de nadie, ni que se pueda perder o
filtrar. En su lugar, cosign pide un token OIDC a las Actions de GitHub —que
acredita *qué workflow, de qué repositorio, sobre qué tag* está corriendo—, obtiene
de Sigstore un certificado efímero atado a esa identidad, firma con él, y publica
la entrada en [Rekor](https://docs.sigstore.dev/logs/overview/), un log de
transparencia público.

El resultado es que quien descarga puede comprobar dos cosas distintas:

1. Que los bytes son los que se firmaron (la firma).
2. **Quién los firmó**: no "alguien con una clave", sino "el workflow
   `release.yml` del repositorio `nucleoledger/nucleo`, en el tag `vX.Y.Z`". Eso
   es lo que una clave privada no puede decir.

Y esa afirmación queda en un log de transparencia que ni quien publica puede
reescribir después. Es exactamente la propiedad que Núcleo ofrece para los
registros de sus usuarios, aplicada a su propia distribución.

### Lo que NO va en el binario publicado

Los ganchos de prueba —`NUCLEO_TEST_SEED`, `NUCLEO_TEST_CLOCK`,
`NUCLEO_TEST_PASSPHRASE` y, desde v0.3.0-alpha, `NUCLEO_TEST_DIE_AT`, que mata el proceso
a medias de un cambio de passphrase para probar ADR-029, y desde v0.3.1-alpha
`NUCLEO_TEST_PAUSE_AT`, que lo detiene en una frontera, y desde v0.4.0-alpha
`NUCLEO_TEST_CARDS`, que pasaría las tarjetas de la clave de supresión a `erasure-key authorize` sin consola— viven tras el build tag `testhooks`, y goreleaser
compila **sin** ese tag. Ese código no está en el ejecutable que se publica.

Un binario publicado que los honrara permitiría fijar desde el entorno del
proceso el material "aleatorio" con el que se generan las claves de un vault.
Que el gancho estuviera "apagado por una condición" no bastaría: seguiría siendo
código presente y alcanzable. Lo que no se compiló no tiene esa superficie.

El binario publicado sí conoce los NOMBRES de esas variables, porque los necesita
para rechazarlas: si alguna está definida, **aborta** con un error que lo
explica, en vez de avisar y seguir. Se puede comprobar sobre el binario
descargado:

```bash
# El código de los ganchos no está:
strings nucleo | grep -c "HONRA los ganchos de prueba"   # → 0
strings nucleo | grep -c "SetMetaTxHook"                 # → 0 (el de ADR-029)
# Y el rechazo sí:
NUCLEO_TEST_SEED=x ./nucleo status ; echo $?             # → 1
NUCLEO_TEST_DIE_AT=x ./nucleo status ; echo $?           # → 1
NUCLEO_TEST_PAUSE_AT=x ./nucleo status ; echo $?         # → 1 (desde v0.3.1-alpha)
NUCLEO_TEST_CARDS=x ./nucleo status ; echo $?            # → 1 (desde v0.4.0-alpha)
```

Comprobado sobre el binario linux/amd64 de v0.3.0-alpha: 0, 0, 1 y 1. Sobre el de
v0.3.1-alpha, 0 y 0, y las cinco variables rechazadas con 1; en un binario compilado con
`-tags testhooks`, las dos búsquedas dan 1. Sobre el de v0.4.0-alpha, 0 y 0, y las seis
variables rechazadas con 1.

Se firma **el fichero de checksums**, no cada archivo por separado. El
`checksums.txt` contiene el SHA-256 de todos los artefactos, así que una firma
sobre él cubre a todos, y verificarla son dos comandos en vez de doce.

---

## Publicar una versión

### Antes del tag

- [ ] **El CI (`ci.yml`) en verde sobre ese mismo commit de `main`**:
      `gh run list --workflow ci.yml --branch main --commit "$(git rev-parse HEAD)"` dice
      `completed success`. Desde el Sprint 45 `ci.yml` no corre en los tags —correría en
      paralelo a `release.yml` y `publish-npm.yml` sin bloquearlos—, así que esta casilla es
      la que pone el CI completo (los tres sistemas, el fuzz, el diferencial, los workflows)
      delante del release.
- [ ] `go test ./... -race` en verde.
- [ ] `go test -tags testhooks ./... -race` en verde.
- [ ] `./scripts/lint.sh` sin issues: es el lint del CI, con su versión y su Go (abajo,
      [El lint local es el del CI](#el-lint-local-es-el-del-ci)).
- [ ] `./scripts/demo-criterio-exito.sh` en verde. Es el criterio del proyecto:
      si falla, no hay versión que publicar.
- [ ] `cd sdk/ts && npm ci && npm run typecheck && npm test` en verde.
- [ ] `php sdk/php/test/run.php` en verde, con `NUCLEO_BIN` apuntando a un binario de
      este commit para que incluya el sellado de punta a punta.
- [ ] El diferencial de tres vías (Go, TypeScript, PHP) sin divergencias, con
      `NUCLEO_DIFERENCIAL_EXIGE_PHP=1`: los pasos están en el job `diferencial` de
      `ci.yml`.
- [ ] `cd examples/erp-node && npm run setup && npm run demo` en verde: el ejemplo
      de integración usa el SDK **publicado**, así que si el formato del recibo
      cambió y el SDK no se ha publicado, esto falla, y es el aviso de publicar
      primero el SDK (tag `vsdk-*`) y después el binario.
- [ ] **Repetir el ensayo de actualización contra el HEAD final**, justo antes de
      etiquetar: `./scripts/ensayo-actualizacion.sh vX.Y.Z-anterior` (por omisión,
      `v0.6.0-alpha` con el SDK `0.6.0-alpha.0`; `NUCLEO_ENSAYO_SDK` elige la versión del SDK de npm que
      acompañaba a esa: `NUCLEO_ENSAYO_SDK=0.5.0-alpha.0 ./scripts/ensayo-actualizacion.sh v0.5.0-alpha`). Necesita `cosign` (la versión de `release.yml`): sin él sale
      con 2 antes de descargar nada. Baja primero `checksums.txt` y su firma, la verifica
      con cosign, y **solo entonces** baja el binario publicado y comprueba su sha256
      contra ese manifiesto ya autenticado, antes de ejecutarlo (el orden lo fija
      `scripts/test-ensayo-orden.sh`, sin red). Crea con él un despliegue de verdad y lo
      lleva al HEAD: apertura con la misma política, sellado, `sync` contra la misma
      memoria del testigo, una supresión autorizada, la firma ML-DSA-44 del recibo viejo
      (`"verified"` con `logMLDSAKey`), la anulación con `void --block 1` de una factura
      sellada por la versión vieja (`reconcile` la da en `voided`, código 0, y
      `tercero-anulacion.sh comprueba` sus dos recibos) y los recibos verificados con el SDK
      publicado de esa versión, con el del HEAD y con la versión del HEAD instalada desde
      npm (si no está publicada, el ensayo falla: el SDK va antes). No está
      en `scripts/compuerta.sh` porque necesita red. Sale con 2 si no puede comprobar, o
      no cuadra, que el binario descargado es el firmado, y con 1 si falla cualquier
      comprobación. `NUCLEO_ENSAYO_SIN_FIRMA=1` lo deja seguir sin cosign, y entonces
      termina en «ENSAYO EN VERDE — SIN FIRMA VERIFICADA»: **eso no vale para este
      paso**. Lo que diga va al apartado de actualización del CHANGELOG.
- [ ] **Desde la versión que lleva la anulación (ADR-035): el ensayo de compatibilidad**,
      `./scripts/ensayo-anulacion-compat.sh` (red, `cosign` y PHP con ext-sodium en
      `NUCLEO_PHP` o `php`). Crea con el HEAD un ledger con una anulación y comprueba que el
      binario publicado de v0.5.0-alpha —verificado con cosign antes de ejecutarlo, en el
      orden de arriba— da el evento por `"faltante"` con código 2, que el HEAD lo da en
      `voided` con código 0, y que los recibos de la factura y de la anulación valen con
      `@nucleoledger/verify@0.5.0-alpha.0` de npm y con el SDK de PHP del tag. Es lo que el
      CHANGELOG dice en «Breaking». Tampoco está en la compuerta, porque necesita red.
- [ ] `CHANGELOG.md` con la sección de la versión, escrita a mano.
- [ ] **La documentación vigente, contra lo que el código hace.** Releer `SECURITY.md`
      contra `docs/GARANTIAS.md`: ninguna viñeta de «Out of scope» contradice una garantía,
      y cada límite que dice es el de su fila Lnn. Y que el README «Status» y el «Estado:»
      de `TODO.md` nombren la versión que se etiqueta y digan lo que hay de verdad: las
      rondas, la última recompilación comprobada, lo que falta. **Lo automatiza**
      `cmd/nucleo/docs_vigentes_test.go`, dentro de la compuerta: que cada viñeta de «Out of
      scope» enlace GARANTIAS y cite un Lnn que existe, que ninguna cite un Gnn, y que el
      README y TODO nombren la versión de la entrada más reciente del CHANGELOG. **No lo
      automatiza** —es lectura, a mano—: que el texto de cada viñeta diga lo mismo que su
      Lnn, ni que el resto del README, de TODO y de PLAN siga siendo verdad. En el Sprint 22
      las dos viñetas falsas de SECURITY llevaban ahí desde la v0.2 sin que nada fallara.
- [ ] `git status` limpio.
- [ ] `goreleaser check` sin errores.

Una prueba en seco, que compila los seis binarios sin publicar nada:

```bash
goreleaser release --snapshot --clean --skip=sign
ls dist/
```

Desde el Sprint 43 la hace también el CI, en `.github/workflows/release-snapshot.yml` (ver
[Las actions, fijadas](#las-actions-fijadas)), con la misma goreleaser que el release. En local
hace falta un git que lea los tags firmados con SSH: con git 2.34.1,
`git tag --format=%(contents:body)` revienta sobre ellos («Out of memory, malloc failed»),
goreleaser lo ignora en modo snapshot, y el binario sale con `commit none · 0001-01-01`.

### Las actions, fijadas

**Toda `uses:` de los workflows va por el SHA del commit**, con la versión al lado como
comentario (`actions/checkout@3d3c42e5… # v7.0.1`). Una etiqueta —`@v7`— la puede mover quien
mantiene la action, y el siguiente run ejecutaría otro código sin que aquí cambiara nada; un SHA
no se mueve. Lo exige el job `workflows` de `ci.yml`: zizmor con la política `hash-pin` para
toda action (`.github/zizmor.yml`), y actionlint para la validez de los workflows y shellcheck
en cada `run:`. Lo de fuera de las actions, también exacto: goreleaser `v2.20.3`, cosign
`v2.5.2`, golangci-lint `v2.14.0`, shellcheck `v0.11.0`, actionlint y zizmor, cada binario
comprobado con su sha256 antes de ejecutarlo; Go, por la directiva `toolchain` de `go.mod`.
**Flotan todavía, dentro de su línea**: Node (`sdk/ts/.nvmrc` dice `22`) y PHP (`'8.3'` en el
job `diferencial`); está en `TODO.md`.

El inventario del Sprint 43 (2026-11-26). «Runtime» es lo que declara el `action.yml` de esa
versión; en las compuestas, también lo que anidan:

| action | antes | runtime | ahora | runtime |
|---|---|---|---|---|
| `actions/checkout` | `@v7` | node24 | `@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1` (el commit de `v7`) | node24 |
| `actions/setup-go` | `@v7` | node24 | `@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0` (ídem) | node24 |
| `actions/setup-node` | `@v7` | node24 | `@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0` (ídem) | node24 |
| `actions/upload-artifact` | `@v7` | node24 | `@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2` (ídem) | node24 |
| `actions/cache` | `@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0` | node24 | sin cambios | node24 |
| `shivammathur/setup-php` | `@v2` | node24 | `@eb7c497e18156a6bbabfef1d3a82760b9eda3962 # 2.40.0` (el commit de `v2`) | node24 |
| `golangci/golangci-lint-action` | `@v9` | node24 | `@ba0d7d2ec06a0ea1cb5fa41b2e4a3ab91d21278a # v9.3.0` (el commit de `v9`) | node24 |
| `sigstore/cosign-installer` | `@v3` | composite | `@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4` | composite |
| `goreleaser/goreleaser-action` | `@v6` | **node20** | `@a4f02ab5355a589de60d917a659ce617ed19b3de # v7.3.0` | node24 |
| `actions/attest-build-provenance` | `@v2` | composite, sobre `actions/attest` v2.4.0 (**node20**) | `@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2` | composite, sobre `actions/attest` v4.2.1 (node24) |

En las siete primeras el SHA es el commit al que apuntaba su etiqueta mayor el día del cambio:
corre exactamente el mismo código que antes. Las tres de `release.yml` suben de versión con los
mismos inputs: cosign-installer v4 sigue instalando cosign v2.x (`cosign-release: 'v2.5.2'`, sin
cambios) y lo verifica con su cosign de arranque v3.1.5 contra la clave de release de sigstore
—reproducido en local: «Verified OK», y el binario instalado tiene el sha256 de siempre,
`bcfeae05…`—; `create-storage-record`, nuevo en attest v4, solo actúa con
`push-to-registry: true`. **Esas dos solo se ejecutan con un tag**: las prueba el próximo release.

**Actualizar una action** (o revisar la PR de Dependabot, que hace lo mismo):

```bash
R=goreleaser/goreleaser-action; V=v7.3.0
gh api repos/$R/git/ref/tags/$V --jq '.object.type + " " + .object.sha'
# si dice «tag» (anotado), sigue hasta el commit:
gh api repos/$R/git/tags/<ese sha> --jq '.object.type + " " + .object.sha'   # → commit <SHA>
gh api "repos/$R/contents/action.yml?ref=<SHA>" --jq .content | base64 -d | grep -A2 '^runs:'
```

El SHA que va en el workflow es el del **commit**, no el del objeto tag, y el comentario dice su
versión. Antes de subir: las notas de versión, por si cambian inputs, y el runtime. zizmor, en
línea, comprueba además que el SHA pertenezca de verdad al repositorio de la action
(`impostor-commit`).

**El release en seco, en el CI.** `release-snapshot.yml` corre en cada push a `main` que toque
`.goreleaser.yaml`, `release.yml`, `release-snapshot.yml`, `go.mod` o `go.sum`, cada lunes y a
mano: la misma imagen, la misma goreleaser-action@SHA y la misma goreleaser que `release.yml`
—`scripts/workflows-coinciden.sh`, en la compuerta y en el job `workflows`, falla si difieren o
si alguna flota—, con `release --snapshot --clean --skip=sign`. Exige seis archivos y
`checksums.txt`; `NOTICE`, `AUTHORS`, `LICENSE` y el binario en linux/amd64; `nucleo version`
con el commit corto del HEAD y una fecha real; y las seis `NUCLEO_TEST_*` abortando con 1. No
prueba la firma ni la procedencia.

**Dependabot** (`.github/dependabot.yml`): una PR por semana y ecosistema —Actions, módulos de
Go, npm de `sdk/ts`, `examples/erp-node` y `tools/mermaid`—, para versiones con al menos siete
días publicadas. Son la excepción de [CONTRIBUTING](../CONTRIBUTING.md).

**cosign 3, todavía no**: es una decisión, no una actualización (el comentario de `release.yml`
dice por qué), y está en `TODO.md`.

### El lint local es el del CI

`./scripts/lint.sh` lee del job `lint` de `.github/workflows/ci.yml` la versión de
golangci-lint y la de Go, descarga ese binario oficial —comprobando su sha256 contra el
`checksums.txt` del release— a `~/.cache/nucleo/`, y hace las dos pasadas del CI: sin tags
y con `-tags testhooks`. El Go lo toma de donde lo toma el job: desde el Sprint 15,
`go-version-file: go.mod`, es decir, la directiva `toolchain` de `go.mod` (abajo, «La versión
de Go»), y lo usa con `GOTOOLCHAIN`. Para cambiar golangci-lint se cambia **una** línea, la
de `ci.yml`; para cambiar el Go, otra, la de `go.mod`.

Existe porque el 2026-10-09 el CI falló (run 38002811302) con la compuerta local en verde:
mismo golangci-lint, v2.13.2, distinto Go. El CI ya tenía Go 1.27.2 y aquí había 1.27.1, y
con 1.27.2 esa versión no lee los datos de exportación del compilador —*«export data
version 5 is greater than maximum supported version 4»*—, porque trae
`golang.org/x/tools` v0.49.0. Con la `ci.yml` de ese commit, el script reproduce los mismos
dos errores; con v2.14.0 (x/tools v0.50.0), 0 issues en las dos pasadas. Comprobado
también que rechaza un binario cuyo sha256 no coincide, y que falla sin red.

Funciona en Linux y macOS (amd64 y arm64); en Windows, desde WSL.

### Las herramientas de desarrollo, con versión y checksum

Ninguna entra en el binario ni es dependencia del producto; las exigen el ensayo, la
compuerta o la prueba en seco, y cada una se instala comprobando de dónde viene:

| herramienta | versión | comprobación | dónde se fija |
|---|---|---|---|
| cosign | v2.5.2 | sha256 `bcfeae05557a9f313ee4392d2f335d0ff69ebbfd232019e3736fb04999fe1734`, el de `cosign_checksums.txt` | `release.yml` (`cosign-release`) |
| shellcheck | v0.11.0 | sha256 del `.linux.x86_64.tar.xz` `8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198`, el digest que publica GitHub | `ci.yml`, job `scripts` |
| goreleaser | v2.20.3 | sha256 del tarball (`a36d5d7d…`) contra `checksums.txt`, cuya firma cosign se verifica con la identidad del workflow de goreleaser en su tag | `release.yml` y `release-snapshot.yml` (`version: 'v2.20.3'`, exacta desde el Sprint 43; antes `~> v2`) |
| actionlint | 1.7.12 | sha256 contra su `checksums.txt` | `ci.yml`, job `workflows` |
| zizmor | v1.33.1 | sha256 `3e6a301c…`, el digest que expone GitHub para el asset (no publica fichero de checksums) | `ci.yml`, job `workflows` |
| OpenSSL | 3.5.9 | sha256 `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a` **y** firma PGP de la clave `B146 647E 45A7 B339 47AB 226B 2A2C 87D1 6169 2D40` | `scripts/instala-openssl.sh` |

OpenSSL 3.5.9 es la implementación independiente de ML-DSA-44 con la que se generan y se
comprueban los vectores ML-DSA (ADR-034, decisión 7; ADR-024, enmienda del 2026-10-24): no
la usa el producto. Se instala, compilada y sin tocar el OpenSSL del sistema, con

```bash
./scripts/instala-openssl.sh      # en ~/.local/opt/openssl-3.5.9; un par de minutos, con red
```

La huella de la clave de firma se tomó de **dos fuentes independientes**, que coincidían el
2026-10-24: la página de descargas de openssl.org (<https://openssl-library.org/source/>,
«signed by the OpenSSL signing certificate whose primary key has the fingerprint …») y
`doc/fingerprints.txt` del repositorio de GitHub en el tag `openssl-3.5.9` («OpenSSL:»).
Firma la subclave `C46E D3F2 CBEF DA1F DAAD A442 64ED 7B1D CCE7 1CB2`, certificada por la
primaria; el script compara la huella de la primaria que da `gpg` en `VALIDSIG`. Subir de
versión es cambiar las tres constantes del script, con las dos fuentes otra vez.

### El tag

Desde `v0.3.0-alpha`, el tag va **firmado** con una clave SSH (`-s` en vez de `-a`; ver
[Firmar el tag con una clave SSH](#firmar-el-tag-con-una-clave-ssh)):

```bash
git tag -s v0.3.0-alpha -m "v0.3.0-alpha" && git tag -v v0.3.0-alpha
# solo con código 0 y «Good "git" signature for <tu correo>»:
git push origin v0.3.0-alpha
```

**El push, aparte y después de ver la firma.** Si la passphrase de la clave falla, `git tag -s`
avisa (*incorrect passphrase supplied to decrypt private key*) pero **deja creado un tag sin
firma**, y las órdenes siguientes de un bloque pegado se ejecutan igual: el `git push` lo sube.
Pasó con `v0.7.0-alpha` el 2026-12-24 (ver
[Errores y cómo deshacerlos](#errores-y-cómo-deshacerlos)). El `&&` para en el `git tag -v`,
que con un tag sin firma dice *no signature found* y sale con 1; el push va en su propia orden.

`v0.1.0-alpha`, `v0.2.0-alpha` y `vsdk-0.2.0-alpha.0` son tags anotados **sin** firma
(`git tag -a`); lo que está firmado de esos releases son los artefactos.

El push del tag es lo que dispara el workflow. **Nada más lo dispara**: un push
a `main` no publica, y **un tag del SDK tampoco**.

`release.yml` escucha solo los tags del core: `v` seguida de un **dígito**
(`v[0-9]*`). Los del SDK de TypeScript empiezan por `vsdk-` y los atiende
`publish-npm.yml`. Hasta el 25 de septiembre de 2026 el filtro era `v*`, que
capturaba los dos: el tag `vsdk-0.2.0-alpha.0` lanzó el release del binario (run
36098169879), pasó los tests y la demo, y solo se paró porque goreleaser no pudo
leer `vsdk-0.2.0-alpha.0` como versión semántica. No publicó nada, pero lo que lo
impidió fue un parser, no un control. Además, el workflow le pasa a goreleaser el
tag que lo disparó (`GORELEASER_CURRENT_TAG`): en ese run, goreleaser había elegido
por su cuenta el tag del SDK como versión.

Así que las dos cadencias son independientes de verdad, y no solo en el papel:
un tag `vsdk-*` publica el paquete de npm y nada más, y un tag `vX.Y.Z` publica los
binarios y nada más.

### Después

1. El workflow deja el release **en borrador**. Es deliberado: da la oportunidad
   de mirar los artefactos antes de que exista para el mundo.
2. Verifica tu propio release con el procedimiento de abajo, desde otra máquina
   y descargando de la página. Si no puedes verificarlo tú, tus usuarios tampoco.
   Con las **dos** recetas mientras se publiquen las dos firmas: `--bundle` con
   `checksums.txt.sigstore.json`, y `--signature`/`--certificate` con `.sig` y `.pem`.
   El primer release con bundle es el primero en que esa receta se ejecuta sobre un
   artefacto de este repositorio: antes se comprobó sobre un bundle equivalente
   (goreleaser v2.18.2) y sobre uno escrito por el mismo cosign que usa CI.
3. Escribe las notas del release en **`docs/releases/vX.Y.Z.md`**, commitéalas y
   aplícalas desde ahí:

   ```bash
   gh release view vX.Y.Z --json body --jq .body   # el cuerpo que dejó goreleaser
   # docs/releases/vX.Y.Z.md = ese cuerpo + lo que se añade, en un commit propio
   gh release edit vX.Y.Z --notes-file docs/releases/vX.Y.Z.md
   gh release view vX.Y.Z                           # comprobar que quedó aplicado
   ```

   Las notas viven en el historial del repositorio y no solo en la interfaz de
   GitHub: las de v0.2.0-alpha se escribieron primero fuera del repositorio y se
   perdieron. `gh release edit --notes-file` cambia el texto y nada más —ni los
   artefactos ni las firmas—. Qué llevan como mínimo: el enlace al CHANGELOG del
   tag, cómo instalar el SDK y comprobar su procedencia, cómo verificar esa
   descarga, y el estado sin adornos. Ejemplo: [`releases/v0.2.0-alpha.md`](releases/v0.2.0-alpha.md).
4. Publica el borrador.

### Firmar el tag con una clave SSH

Lo que firma un tag no son los binarios —eso lo hace cosign desde el CI, sin clave de
nadie—, sino **quién decidió que este commit es la versión**. Con git ≥ 2.34 basta una
clave SSH; no hace falta GPG. La clave es del dev y la configura el dev: aquí solo va la
receta.

Una vez, en este repositorio (o con `--global`):

```bash
git config gpg.format ssh
git config user.signingkey ~/.ssh/id_ed25519.pub     # la PÚBLICA de la clave con la que firmas
```

Para **verificar** —tú, y cualquiera—, git necesita una lista de firmantes de confianza:
una línea por clave, con el correo con el que git firma los tags (`user.email`).

```bash
mkdir -p ~/.config/git
echo "$(git config user.email) namespaces=\"git\" $(cat ~/.ssh/id_ed25519.pub)" >> ~/.config/git/allowed_signers
git config gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
```

Firmar y comprobar:

```bash
git tag -s v0.3.0-alpha -m "v0.3.0-alpha"
git tag -v v0.3.0-alpha
```

Lo que cuenta es el **código de salida 0** y la línea con **`for <correo>`**:

```
Good "git" signature for <tu user.email> with ED25519 key SHA256:…
```

Cuidado con la parecida: con una clave que **no** está en `allowed_signers`, git imprime
*«Good "git" signature with ED25519 key …»* —sin `for`— seguido de *«No principal
matched.»* y sale con **1**. La firma es matemáticamente buena, pero de una clave que no es
la tuya. Sin `gpg.ssh.allowedSignersFile`, `git tag -v` falla con *«gpg.ssh.allowedSignersFile
needs to be configured and exist»*.

Comprobado el 2026-09-28 con git 2.34.1 y OpenSSH 8.9 en un repositorio desechable y una
clave de usar y tirar: los tres casos —clave de la lista (0), clave ajena (1), sin lista
(error)— dan exactamente lo de arriba, y el tag firmado sigue siendo un tag anotado
(`git for-each-ref` dice `tag`), que es lo que leen `release.yml` y goreleaser.

Para que GitHub lo marque como **Verified**, sube la misma clave pública en
*Settings → SSH and GPG keys* como **Signing key** (no como clave de autenticación). Eso no
se ha comprobado aquí: depende de la cuenta. Y para que un tercero lo verifique sin GitHub,
publica la línea de `allowed_signers` —correo y clave pública— junto a la política o en el
README.

El tag del SDK (`vsdk-*`) se firma igual: `git tag -s vsdk-0.3.0-alpha.0 -m "sdk 0.3.0-alpha.0"`.

### Errores y cómo deshacerlos

Un tag empujado que resultó estar mal:

```bash
git tag -d v0.2.0-alpha
git push --delete origin v0.2.0-alpha
```

Borra también el release en borrador desde la interfaz de GitHub. **La entrada de
Rekor no se borra** —es un log de transparencia y esa es su gracia—, así que
quedará constancia de que se firmó algo con ese tag. No es un problema: es
información honesta. Publica la corrección con un tag nuevo, nunca reutilizando
el anterior.

**La excepción, cuando no llegó a firmarse nada.** La regla existe por la entrada de Rekor. El
2026-12-24 se subió un `v0.7.0-alpha` **sin firma** (falló la passphrase; ver [El tag](#el-tag)),
y su `release.yml` (run 51515003005) se canceló durante «Comprobaciones antes de publicar»,
antes de goreleaser: sin binarios, sin firma de cosign, sin atestación, sin entrada en Rekor y
sin borrador. Se borró el tag (local y remoto), se recreó firmado sobre el mismo commit y se
subió aparte; el release salió del run 51515960957. Antes de reutilizar un nombre, comprueba
las dos cosas: que el run se paró antes del paso de goreleaser (`gh run view <id>`) y que no hay
release con ese tag (`gh release view <tag>`).

---

## Verificar una descarga

Necesitas [cosign](https://docs.sigstore.dev/cosign/system_config/installation/).
Son unos treinta segundos.

### 1. Descarga

De la página del release, tres ficheros:

- el archivo de tu plataforma, p. ej. `nucleo_0.3.0_linux_amd64.tar.gz`
- `checksums.txt`
- `checksums.txt.sigstore.json` —el **bundle** de Sigstore: la firma, el certificado y
  la prueba de inclusión en Rekor, en un solo fichero—

Los releases **v0.1.0-alpha y v0.2.0-alpha no tienen bundle**: se publicaron con
`checksums.txt.sig` y `checksums.txt.pem`, y se verifican con la
[receta anterior](#releases-sin-bundle-v010-alpha-y-v020-alpha). El bundle se publica
a partir del siguiente release.

### 2. Comprueba quién firmó los checksums

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/nucleoledger/nucleo/\.github/workflows/release\.yml@refs/tags/v[0-9]' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Debe imprimir `Verified OK`. Funciona igual con cosign 2 y con cosign 3; comprobado con
2.5.2 y 3.1.3 sobre un bundle keyless firmado desde GitHub Actions, que es lo que produce
`release.yml`.

**Los dos `--certificate-*` no son opcionales.** Sin ellos, cosign comprueba que
la firma es válida pero no *de quién*, y cualquiera puede producir una firma
válida a su propio nombre. Lo que hace útil a este comando es que exige que quien
firmó sea el workflow `release.yml` de este repositorio, ejecutándose sobre un
tag **del core** —`v` seguida de un dígito, el mismo filtro con el que se dispara
`release.yml`—. La expresión terminaba antes en `refs/tags/` y aceptaba cualquier
tag; con `release.yml` escuchando también los `vsdk-*` (ver [El tag](#el-tag)),
eso dejaba pasar una firma hecha sobre un tag del SDK. Si sabes qué versión
descargaste, es mejor aún la identidad exacta, como en el script de abajo.

La identidad es la que lleva el certificado: el del release `v0.1.0-alpha` dice
`https://github.com/nucleoledger/nucleo/.github/workflows/release.yml@refs/tags/v0.1.0-alpha`
(leído con `openssl x509 -ext subjectAltName`).

**Por qué el bundle.** cosign 3 da por obsoletos `--signature` y `--certificate`
(*«please use --bundle»*): la receta anterior funciona hoy, con un aviso, y dejará de
funcionar cuando los quite. `--bundle` es la que queda, y es la que ya usan sigstore y
goreleaser para sus propios releases.

### Releases sin bundle: v0.1.0-alpha y v0.2.0-alpha

Estos dos se firmaron solo con `.sig` y `.pem`. Descarga `checksums.txt.sig` y
`checksums.txt.pem` en lugar del bundle, y:

```bash
cosign verify-blob checksums.txt \
  --signature checksums.txt.sig \
  --certificate checksums.txt.pem \
  --certificate-identity "https://github.com/nucleoledger/nucleo/.github/workflows/release.yml@refs/tags/v0.2.0-alpha" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Comprobado el 2026-09-26 sobre los dos releases publicados: `Verified OK` con cosign
2.5.2, y con cosign 3.1.3 también, precedido de dos avisos de obsolescencia
(`Flag --signature has been deprecated…`). Esos avisos son esperables y no afectan al
resultado. El día que cosign quite las banderas, para verificar estos dos releases hará
falta un cosign anterior a esa versión, y se dirá aquí.

### 3. Comprueba que tu archivo es uno de los que se firmaron

```bash
sha256sum --ignore-missing -c checksums.txt
```

Debe imprimir `OK` para el fichero que descargaste.

Ese es el enganche entre los dos pasos: la firma cubre el `checksums.txt`, y el
`checksums.txt` cubre tu archivo. Comprobar solo uno de los dos no demuestra nada.

### 4. Y ya

```bash
tar xzf nucleo_0.2.0-alpha_linux_amd64.tar.gz
./nucleo help
```

### 5. Opcional: la procedencia SLSA

La firma de cosign dice que `checksums.txt` salió de `release.yml` sobre ese tag. La
procedencia SLSA lo dice de **cada archivo**, y además de qué commit: `release.yml` la
genera con `actions/attest-build-provenance` y GitHub la guarda junto al repositorio. Se
comprueba con [`gh`](https://cli.github.com/), sobre el archivo que descargaste, sin
descomprimirlo:

```bash
gh attestation verify nucleo_0.4.0-alpha_linux_amd64.tar.gz \
  --repo nucleoledger/nucleo \
  --signer-workflow nucleoledger/nucleo/.github/workflows/release.yml \
  --source-ref refs/tags/v0.4.0-alpha \
  --source-digest 978156fd39fa8accb7e5aa00e64b0ce83163c8bb
```

`--source-ref` es el tag de tu versión, y `--source-digest` el commit completo de ese tag
(`git rev-parse v0.4.0-alpha^{commit}` en un clon, o el que dicen sus notas). En una
terminal imprime los criterios que exige y termina así:

```
✓ Verification succeeded!

The following 1 attestation matched the policy criteria

- Attestation #1
  - Build repo:..... nucleoledger/nucleo
  - Build workflow:. .github/workflows/release.yml@refs/tags/v0.4.0-alpha
  - Signer repo:.... nucleoledger/nucleo
  - Signer workflow: .github/workflows/release.yml@refs/tags/v0.4.0-alpha
```

y sale con `0`. **Sin terminal** —en un script, con la salida a un fichero o a una
tubería— no imprime nada cuando verifica: lo que cuenta es el código de salida. Con el
tag de otra versión sale con `1` y lo dice:

```
Error: expected SourceRepositoryRef to be refs/tags/v0.3.1-alpha, got refs/tags/v0.4.0-alpha
```

Lo mismo con otro commit, otro workflow u otro repositorio: cada bandera es un criterio que
se exige, y quitarla es dejar de exigirlo.

**Necesita `gh` autenticado**, con cualquier cuenta de GitHub (`gh auth login`, o
`GH_TOKEN`): la atestación se pide a la API de GitHub, y sin credenciales `gh` sale con `4`
y pide `gh auth login` antes de mirar nada. Ese `4` no es un veredicto sobre el archivo.
Comprobado el 2026-10-17 con gh 2.100.0, con y sin credenciales, sobre el archivo
linux/amd64 de v0.4.0-alpha; los releases anteriores, desde v0.1.0-alpha, también tienen
la suya.

### Verificación en un solo comando

Para meterlo en un script de instalación:

```bash
set -euo pipefail
VER=0.2.0-alpha
BASE=https://github.com/nucleoledger/nucleo/releases/download/v$VER
ARCHIVO=nucleo_${VER}_linux_amd64.tar.gz
# La identidad EXACTA: el workflow release.yml sobre el tag de esta versión, no
# sobre cualquier tag.
ID="https://github.com/nucleoledger/nucleo/.github/workflows/release.yml@refs/tags/v$VER"
ISSUER=https://token.actions.githubusercontent.com

curl -fsSLO "$BASE/$ARCHIVO"
curl -fsSLO "$BASE/checksums.txt"

# Desde el release siguiente a v0.2.0-alpha, con bundle; v0.1.0-alpha y v0.2.0-alpha
# solo tienen .sig y .pem. Las dos ramas exigen la misma identidad: no es una
# verificación más débil, es el mismo hecho en otro envoltorio. La sonda va sin -S:
# que un release antiguo no tenga bundle no es un error, y no debe parecerlo.
if curl -fsLO "$BASE/checksums.txt.sigstore.json"; then
  cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER"
else
  curl -fsSLO "$BASE/checksums.txt.sig"
  curl -fsSLO "$BASE/checksums.txt.pem"
  cosign verify-blob checksums.txt \
    --signature checksums.txt.sig --certificate checksums.txt.pem \
    --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER"
fi

sha256sum --ignore-missing -c checksums.txt
tar xzf "$ARCHIVO"
```

### Si la verificación falla

**No ejecutes el binario.** Un fallo aquí significa una de tres cosas: la
descarga se corrompió, estás mirando ficheros de releases distintos, o alguien
puso algo que no es lo que se publicó. Vuelve a descargar; si sigue fallando,
[abre un issue](https://github.com/nucleoledger/nucleo/issues) con la salida
exacta de cosign.

---

## La clave de un testigo, en Windows

`nucleo witness serve` guarda su clave privada junto a su base de datos y, en
Unix, **rehúsa arrancar si ese fichero es legible por otros usuarios**: un testigo
cuya clave privada puede leer cualquiera no atestigua nada, porque quien la lea
puede firmar en su nombre.

En Windows esa comprobación **no se hace**. Los permisos que Go expone allí son
una traducción aproximada; el control de acceso real vive en la ACL del fichero,
que no se ve desde ahí. Una comprobación que puede decir «está bien» cuando no lo
está es peor que no tenerla, así que no se finge.

Si operas un testigo en Windows, restringe la ACL a tu cuenta:

```powershell
icacls testigo.db.key /inheritance:r /grant:r "$env:USERNAME:(R,W)"
```

## Compilar desde el código

Siempre es una alternativa a descargar, y no depende de confiar en nadie:

```bash
git clone https://github.com/nucleoledger/nucleo
cd nucleo
go build -o nucleo ./cmd/nucleo
```

Eso da un binario que funciona igual, pero no los mismos bytes que el publicado: las
compilaciones de release llevan `-trimpath`, `-ldflags "-s -w"` y tres `-X` —la versión, el
commit y su fecha—. **Hasta v0.4.0-alpha esas tres `-X` no tenían efecto**: el binario no
tenía variables con esos nombres, y el enlazador ignora en silencio una `-X` que no
encuentra. Desde v0.5.0-alpha sí lo tienen —`nucleo version` imprime lo que se le
pasó—, y para obtener los mismos bytes hay que pasar los mismos valores, que es lo que hace
la orden de abajo. Con eso, **sí salen los mismos bytes**, y está comprobado con los ocho
releases publicados, bajando el binario linux/amd64 de la página del release y
recompilándolo desde su tag con la orden de abajo, tal cual:

| release | Go (de `go version -m`) | commit del tag | comprobado |
|---|---|---|---|
| `v0.1.0-alpha` | go1.27.1 | `03d71d8` | 2026-09-25 |
| `v0.2.0-alpha` | go1.27.1 | `6442b03` | 2026-09-25 |
| `v0.3.0-alpha` | go1.27.1 | `b417cb4` | 2026-10-02, sobre el binario del release aún en borrador, desde un clon limpio |
| `v0.3.1-alpha` | go1.27.2 | `5237867` | 2026-10-10, ídem; el primero compilado con un Go distinto del instalado aquí, y reproducido con `GOTOOLCHAIN=go1.27.2` |
| `v0.4.0-alpha` | go1.27.2 | `978156f` | 2026-10-17, ídem, con `GOTOOLCHAIN=go1.27.2`; el primero cuyo Go fija la directiva `toolchain` de `go.mod` del tag |
| `v0.5.0-alpha` | go1.27.2 | `cdc36c4` | 2026-11-17, ídem, con `GOTOOLCHAIN=go1.27.2` y `-X main.date=2026-11-18T03:01:41Z`; el primero cuyas tres `-X` tienen efecto: el recompilado imprime el mismo `nucleo version` que el publicado (`nucleo 0.5.0-alpha · commit cdc36c4 · 2026-11-18T03:01:41Z · go1.27.2`) |
| `v0.6.0-alpha` | go1.27.2 | `281d6c2` | 2026-11-26, sobre el binario del release aún en borrador, desde un clon limpio en el sistema de ficheros de Linux, con `GOTOOLCHAIN=go1.27.2` y `-X main.date=2026-11-26T04:52:34Z`: el mismo `nucleo version` (`nucleo 0.6.0-alpha · commit 281d6c2 · 2026-11-26T04:52:34Z · go1.27.2`) |
| `v0.7.0-alpha` | go1.27.2 | `3f48f47` | 2026-12-24, sobre el binario del release aún en borrador, desde un clon limpio en el sistema de ficheros de Linux, con `GOTOOLCHAIN=go1.27.2` y `-X main.date=2026-12-24T03:25:46Z`: el mismo `nucleo version` (`nucleo 0.7.0-alpha · commit 3f48f47 · 2026-12-24T03:25:46Z · go1.27.2`) |

Y el sha256 del binario linux/amd64, el mismo publicado y recompilado, **entero**: un
hash abreviado a mano ya se copió mal una vez en esta tabla.

```
3c6e55a488ed6877a7977792598097ce1ddceb1fe0538a61edfdcd131035f5c7  v0.1.0-alpha
771ab28a4567b2a35525b04d783b877f7cb5f175064efc79577cbda4337ac3c4  v0.2.0-alpha
189090c88c0bbea8d7f3e17957c7ac8508f9b648325d128d2634e2477dab6212  v0.3.0-alpha
ebfeb36b7dc471d76c5c815800b9c24b1aad78ee7a0312059c2e59a1201f0d24  v0.3.1-alpha
9a52a4e73475cf4a23fe0beec82b9dfcece573e26567ea8c7280989d1a82a779  v0.4.0-alpha
37a7c5b6556a148587bfc149024880dcba140dd5e6cc70b9fa805b8527b441e2  v0.5.0-alpha
6da0f62fced4b9a010c0c18476e127b3802a1ec86d037e858e955fb7e3f71655  v0.6.0-alpha
6d4501b694b85598f688d03d683f3bb92d035f7c18c5a8184603fb1e4a3c7a12  v0.7.0-alpha
```

En los ocho, además, el certificado de la firma lleva la identidad exacta del tag
—`…/release.yml@refs/tags/v0.1.0-alpha`, `…@refs/tags/v0.2.0-alpha`,
`…@refs/tags/v0.3.0-alpha`, `…@refs/tags/v0.3.1-alpha`, `…@refs/tags/v0.4.0-alpha`,
`…@refs/tags/v0.5.0-alpha`, `…@refs/tags/v0.6.0-alpha` y `…@refs/tags/v0.7.0-alpha`—, y los de los siete últimos declaran en su extensión de Sigstore (OID 1.3.6.1.4.1.57264.1.3) el
commit del tag —`6442b03`, `b417cb4f4f4847571ec86337056002143847c3e8`,
`523786724d54a730b70405bbfef483b3ed5fe058`, `978156fd39fa8accb7e5aa00e64b0ce83163c8bb`,
`cdc36c4292a27a524d4706d7d875a2cbcef02cb5`, `281d6c22842840bd5de1f3b6d9a1f469908f0145` y
`3f48f4796b621118b705c6896f4a3c193345fb38`—, el mismo que dice el binario en
`vcs.revision`. El tag `v0.3.0-alpha` es además el primero **firmado con SSH**: GitHub lo
da por válido (`verification.verified: true`, firmante `security@nucleoledger.com`).

```bash
git clone https://github.com/nucleoledger/nucleo && cd nucleo
git checkout v0.2.0-alpha                       # el tag de la versión que comparas
go version -m ruta/al/nucleo-descargado | head -1  # la versión de Go con la que se compiló
C=$(git rev-parse HEAD)
D=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X main.version=0.2.0-alpha -X main.commit=$C -X main.date=$D" \
  -o nucleo ./cmd/nucleo
sha256sum nucleo ruta/al/nucleo-descargado     # tienen que coincidir
./nucleo version     # desde v0.5.0-alpha: la versión, $C y $D
```

Con las `-X` con efecto, la receta sigue siendo reproducible: comprobado el 2026-10-17 en el
Sprint 24, con dos clones limpios del commit que añadió `nucleo version` compilados con
esta orden —con `0.0.0-sprint24` como versión—, que dieron el mismo sha256, y cuyo
`nucleo version` imprimió la versión, el commit y la fecha pasados, con `modified: false`.

Dos condiciones, y las dos importan: **la misma versión de Go** —la dice el propio
binario publicado, primera línea de `go version -m`— y **el árbol limpio en el
commit del tag**, porque Go incrusta el commit y si había cambios sin commitear. Si
con las dos el tuyo no coincide con el publicado, eso es exactamente el tipo de cosa
que queremos saber.

Hasta v0.3.1-alpha, `release.yml` compilaba con `go-version: 'stable'`, la última de Go en
el momento del tag, y por eso la versión había que leerla del binario. Desde el Sprint 15
sale de la directiva `toolchain` de `go.mod` del propio tag: sigue siendo la primera línea
de `go version -m`, y ahora además se puede leer en el repositorio.

### La versión de Go

El Go con el que se compila, se prueba, se pasa el lint y se publica es **uno**, y está
escrito en `go.mod`:

```
go 1.27.1          # la versión mínima del lenguaje
toolchain go1.27.2 # el Go que se usa
```

Todos los `setup-go` de los workflows lo leen con `go-version-file: go.mod`, el job `lint` y
`release.yml` comprueban que el Go instalado es **exactamente** ese antes de seguir, y en local
`GOTOOLCHAIN=auto` (el valor por omisión) cambia solo a él al trabajar dentro del módulo, y
`scripts/lint.sh` lo usa también.

Antes no estaba fijado (`go-version: 'stable'`), con la idea de recibir los parches de Go
solos. El precio salió el 2026-10-09: Go 1.27.2 se publicó, el CI lo tomó sin que nadie
cambiara nada aquí, y el lint dejó de funcionar (run 38002811302). Un parche de seguridad que
llega solo también es un cambio que nadie revisó.

**Subirlo es una decisión, con su commit**:

1. Mira qué trae la versión nueva (las notas de go.dev/doc/devel/release) y si alguna
   herramienta del CI necesita subir con ella —golangci-lint ya lo necesitó una vez—.
2. Cambia la línea `toolchain` de `go.mod` —`go mod edit -toolchain=go1.27.3`— y nada más
   en ese commit. La línea `go` solo sube si el código empieza a usar algo de una versión
   nueva del lenguaje.
3. Compuerta completa en local: `go version` dentro del repositorio ya dice la nueva, y
   `./scripts/lint.sh` también.
4. Push y CI en verde: los jobs comprueban que su Go es el de `go.mod`.

Los parches de seguridad de Go hay que mirarlos y subirlos así, a propósito; ya no llegan
solos.

Comprobado al fijarlo (commit `ffe947d`): dos clones limpios en rutas distintas, uno con
`GOTOOLCHAIN=auto` —que cambia solo del go1.27.1 instalado al go1.27.2 de `go.mod`— y otro
con `GOTOOLCHAIN=go1.27.2` explícito, compilados con la receta de «Compilar desde el
código», dan **el mismo binario byte a byte**. Y el mismo commit compilado con go1.27.1 da
otro: la versión de Go no es un detalle, es parte de lo que se reproduce.


---

## Publicar el SDK de TypeScript en npm

El paquete `@nucleoledger/verify` se publica desde
`.github/workflows/publish-npm.yml`, con su propio tag `vsdk-<versión>` para que
su ritmo no quede atado al del binario Go (y `release.yml` no lo escucha: ver
[El tag](#el-tag)). La autenticación es **npm Trusted
Publishing**: OIDC contra ese workflow concreto, sin ningún token de npm en los
secretos del repositorio.

### Lo que hay que configurar una sola vez, en npmjs.com

El paquete tiene que existir antes de poder configurarlo. `0.1.0-alpha.0` se publicó a
mano y sin procedencia (ver CHANGELOG); **`0.2.0-alpha.0` fue la primera versión
publicada por esta vía**, el 2026-09-25, y la configuración de abajo es la que está
hecha.

1. Entrar en `https://www.npmjs.com/package/@nucleoledger/verify` → pestaña
   **Settings**.
2. En la sección **Trusted Publisher**, en "Select your publisher", pulsar
   **GitHub Actions**.
3. Rellenar los campos exactamente así:

   | Campo | Valor |
   |---|---|
   | **Organization or user** | `nucleoledger` |
   | **Repository** | `nucleo` |
   | **Workflow filename** | `publish-npm.yml` |
   | **Environment name** | *dejar vacío* |

   El nombre del workflow es **solo el fichero**, no la ruta, y distingue
   mayúsculas: tiene que coincidir carácter a carácter con el que hay en
   `.github/workflows/`. Si algún día se rellena "Environment name", el job
   necesita además una clave `environment:` con ese mismo nombre, o npm rechaza
   la petición.

4. En **Allowed actions**, marcar que se permite **`npm publish`**, no solo
   `npm stage publish`. Esto importa: desde el 3 de septiembre de 2026 las
   configuraciones nuevas solo permiten *staging* por omisión y la publicación
   directa es opt-in. Si se deja como viene, el workflow falla con 403 aunque
   todo lo demás esté bien.
5. Guardar.

Alternativa, si más adelante se prefiere una aprobación humana por versión: dejar
solo el *staging*, cambiar el último paso del workflow a `npm stage publish`, y
aprobar desde una máquina con `npm stage list @nucleoledger/verify` y
`npm stage approve <stage-id>` (esto sí pide 2FA, y exige npm 11.15.0+).

### Publicar una versión

```bash
# 1. La versión en sdk/ts/package.json es la que manda.
cd sdk/ts && npm version 0.3.0-alpha.0 --no-git-tag-version
# 2. Commit y, ya en la raíz, el tag FIRMADO con el MISMO número.
git commit -am "chore(sdk): versión 0.3.0-alpha.0"
git tag -s vsdk-0.3.0-alpha.0 -m "sdk 0.3.0-alpha.0"
git push origin main vsdk-0.3.0-alpha.0
```

El workflow comprueba que el tag y `package.json` coinciden antes de tocar la
red, y corre typecheck, tests y build antes de publicar. También se puede
disparar a mano (`workflow_dispatch`), y en ese caso la comprobación del tag se
salta porque no hay tag que comprobar.

### El tag de npm, y el paso que queda a mano

El workflow publica con **`--tag latest`**, explícito. Dos razones:

- **npm 11 no publica una prerelease sin `--tag`** (*«You must specify a tag using
  --tag when publishing a prerelease version»*), y el workflow instala npm 11. Se
  comprobó en local, con los mismos pasos del workflow, antes de empujar el primer
  tag `vsdk-*`.
- **`latest` es lo que instala todo el mundo.** Mientras todas las versiones sean
  alfas, dejar `latest` en una anterior es entregar por defecto un verificador que
  quizá no lee los recibos del binario de hoy —que es exactamente lo que pasó con
  0.1.0-alpha.0 frente al recibo @v2—.

El tag `alpha` **se mueve a mano**, cuando el workflow termina en verde:

```bash
npm dist-tag add @nucleoledger/verify@<versión> alpha
npm view @nucleoledger/verify dist-tags    # latest y alpha en <versión>
```

A mano porque trusted publishing autoriza a este workflow a **publicar**, no a
mover dist-tags; eso pide la cuenta y su 2FA. El día de la 1.0 la regla se invierte:
las prereleases se publican con su propio tag y `latest` queda para las estables.

### Qué comprobar después de publicar

- En la página del paquete, la sección **Provenance**: construido desde
  `nucleoledger/nucleo`, workflow `publish-npm.yml`, en el commit del tag. Si no
  aparece, el paquete no salió por esta vía y hay que averiguar por cuál.
- La pestaña de código: `LICENSE`, `README.md`, `dist/` y `package.json`, nada más.
- Que un recibo recién emitido por el binario verifica con el paquete **del
  registro** (`npm pack @nucleoledger/verify@<versión>`, no el build local).

Y se apunta aquí, con su evidencia:

| versión | tag | commit del tag | dist-tags | `npm audit signatures` | fecha |
|---|---|---|---|---|---|
| `0.4.0-alpha.0` | `vsdk-0.4.0-alpha.0` | `ec21632` | `latest` y `alpha` | «1 package has a verified registry signature» y «1 package has a verified attestation» | 2026-10-15 |
| `0.5.0-alpha.0` | `vsdk-0.5.0-alpha.0` | `a4ca446` | `latest` y `alpha` | «1 package has a verified registry signature» y «1 package has a verified attestation»; el tarball trae `LICENSE`, `README.md`, `package.json` y `dist/`, nada más; **reconstruido byte a byte**: `git archive vsdk-0.5.0-alpha.0` extraído en el sistema de ficheros de Linux, `npm ci && npm pack` (Node 22, el de `.nvmrc`) da el sha1 del registro, `767ac56e948f509aefee944ef1244ad784a99327`, y `diff -r` contra su tarball sale vacío | 2026-11-17 (registro: 2026-11-18T02:46Z) |
| `0.6.0-alpha.0` | `vsdk-0.6.0-alpha.0` | `e28156d` | `latest` y `alpha` | «1 package has a verified registry signature» y «1 package has a verified attestation», en un directorio limpio; el tarball trae `LICENSE`, `README.md`, `package.json` y `dist/`, nada más; **reconstruido byte a byte**: `git archive vsdk-0.6.0-alpha.0` extraído en el sistema de ficheros de Linux, `npm ci && npm pack` (Node 22, el de `.nvmrc`) da el sha1 del registro, `a5061161f43a855d9781dc630fe7fe30c1b01ae9`, y `diff -r` contra su tarball sale vacío. El `npm pack` hecho en `/mnt/c` daba otro sha1 (`5d8afaa9…`): por eso se reconstruye fuera | 2026-11-25 (registro: 2026-11-26T04:15Z) |
| `0.7.0-alpha.0` | `vsdk-0.7.0-alpha.0` | `e5177d5` | `latest` y `alpha` (`alpha` movida a mano, con la 2FA) | «1 package has a verified registry signature» y «1 package has a verified attestation», en un directorio limpio; el tarball trae `LICENSE`, `README.md`, `package.json` y `dist/`, nada más; **reconstruido byte a byte** desde `git archive vsdk-0.7.0-alpha.0` en el sistema de ficheros de Linux: el sha1 del registro, `d89d1c112f7cf2b60bf4791da52b05ab77a439f9`, `diff -r` vacío y `gitHead` el commit del tag; un recibo del binario de v0.7.0-alpha verifica con el paquete del registro | 2026-12-24 (registro: 2026-12-24T03:04Z) |

### Si el workflow falla

No se publica nada y el tag se borra sin daño:

```bash
git tag -d vsdk-<versión>
git push origin :vsdk-<versión>
```

Lo que no se recupera es un número de versión **ya publicado** en npm, aunque se
despublique: por eso los fallos se buscan en local antes de empujar el tag.

### Por qué no se pasa `--provenance`

Con trusted publishing, npm genera la atestación de procedencia por su cuenta.
`publishConfig.provenance: true` se queda en `package.json` de todas formas: así
una publicación por cualquier otra vía —una máquina de desarrollo, por ejemplo—
**falla** en vez de salir sin procedencia en silencio. Que esa bandera siga en
pie lo vigila `sdk/ts/test/packaging.test.ts`, porque perderla no rompería nada
visible.

Requisitos de versión, por si el paso de publicar falla sin explicarse: trusted
publishing necesita **npm 11.5.1+** y Node 22.14+. El npm que trae Node 22 es el
10.9.x, así que el workflow instala uno más nuevo a propósito.
