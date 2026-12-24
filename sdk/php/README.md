# SDK de PHP de Núcleo

> **Lo que tu hosting tiene que permitir, antes que nada:** PHP 8.1+ con `ext-sodium`,
> `proc_open` habilitada, el binario `nucleo` en un sistema de ficheros **sin `noexec`**, y
> **≥ ~800 MiB de memoria virtual** por proceso. Si falta algo, el SDK lo dice en el primer
> uso, con lo que hay que pedir:
>
> | si falta | lo que verás | qué hacer |
> |---|---|---|
> | `ext-sodium` | el SDK no carga: *«necesita la extensión PHP "sodium"»* | pedir al proveedor que la active (viene con PHP desde 7.2) |
> | `proc_open` | `SealEnvironmentError`: *«proc_open está deshabilitada… (disable_functions)»* | pedir que la quite de `disable_functions` para tu cuenta, o sellar desde un VPS |
> | ejecutar el binario | `SealEnvironmentError`: *«existe pero no se puede ejecutar… puede estar montado noexec»* | `chmod 0700`; si sigue, `findmnt -no OPTIONS --target /ruta/del/binario` dirá `noexec`: pon el binario en otro sitio o pídelo al proveedor |
> | memoria virtual | `SealEnvironmentError`: *«terminó con código 2 sin escribir su respuesta… Se quedó sin memoria»* | pedir que suban el límite de memoria virtual (el «VMEM»). El `memory_limit` de PHP no cuenta |
>
> Cada fila está comprobada; el detalle, y cómo operar el resto —el testigo, la política,
> la passphrase—, en [docs/OPERACION.md](../../docs/OPERACION.md).

Dos cosas, y la distinción es el ADR entero ([ADR-021](../../docs/adr/ADR-021-sdk-php.md)):

| | qué es | por qué así |
|---|---|---|
| `Nucleo\Verifier` | verificador **nativo** de recibos `receipt@v2` | quien verifica es la contraparte: no puede tener que ejecutar el binario del emisor para comprobar el recibo del emisor |
| `Nucleo\Sealer` | **envoltorio** del binario `nucleo` | el que escribe el ledger tiene que ser uno solo: una segunda implementación no necesita equivocarse en criptografía para romper un ledger, y lo que escriba es append-only |

Sin composer, sin dependencias. Necesita PHP 8.1+ con **ext-sodium** (Ed25519) y
**ext-json**, que vienen con PHP desde 7.2. Si tu proveedor las ha desactivado, el
paquete lo dice al cargarse con el nombre de la extensión.

## Verificar un recibo

```php
require '/ruta/a/sdk/php/autoload.php';

$politica = [
    'origin'    => 'nucleoledger.com/mi-empresa',
    'logKey'    => '5e42…',   // 64 hex, minúsculas
    'signerKey' => '79b5…',   // obligatoria para verificar un recibo (ADR-017)
    // 'erasureKey' => '03a1…', // opcional: autoriza supresiones (ADR-032); no cuenta para el recibo
    'witnesses' => ['witness.example/w1' => '1e98…'],
    'quorum'    => 1,
];

$r = Nucleo\Verifier::verify(file_get_contents('recibo.txt'), $politica);
if (!$r->valid) {
    foreach ($r->reasons as $motivo) {
        echo "✘ $motivo\n";
    }
    return;
}
printf("bloque %d · declarado %s · demostrable %s · testigos: %s\n",
    $r->blockIndex, $r->declaredTime, $r->provableTime, implode(', ', $r->cosigners));
```

`Verifier::verify` **no lanza nunca**: devuelve un `Result` con `reasons`. Un verificador
que lanza obliga a envolver cada llamada en un `try`, y basta un olvido para que un
recibo malo parezca bueno. La política se acepta como array, como texto JSON o como
objeto `Nucleo\Policy`; en los tres casos pasa por el parser estricto de
[PROTOCOL.md §3.2](../../docs/PROTOCOL.md).

Lo que el veredicto afirma, y lo que no, está en el propio recibo: prueba que el registro
estaba en el log y quién lo firmó; no prueba la entrega ni que el emisor no haya emitido
otro recibo del mismo registro para otra persona.

## Sellar desde un ERP

```php
$sealer = new Nucleo\Sealer(
    '/home/usuario/bin/nucleo',        // el binario, chmod 0700
    '/home/usuario/nucleo',            // el despliegue (el que lleva nucleo.db)
    '/home/usuario/.nucleo-pass',      // fichero de passphrase, chmod 0600
    '/home/usuario/politica.json',     // la política: raíz de confianza (ADR-017)
);

try {
    $r = $sealer->sealBytes($xml, 'ecuador.sri.factura.v1', '1790012345001', "factura-$numero");
    if ($r->idempotent) {
        // Ya estaba sellado: este es el bloque del sellado original y no se escribió nada.
    }
    guardarEnMiERP($r->index, $r->hash, $r->payloadHash);
} catch (Nucleo\SealUsageError $e) {      // código 1: bug del integrador
    throw $e;
} catch (Nucleo\SealIntegrityError $e) {  // código 2: incidente, escalar
    avisarAlAdministrador($e->getMessage());
} catch (Nucleo\SealSyncError $e) {       // código 3: reintentar luego
    encolarParaReintento();
} catch (Nucleo\SealEnvironmentError $e) { // el binario no llegó a ejecutarse
    // El arreglo no está en el código: está en el hosting. El mensaje dice qué pedir.
    throw $e;
}
```

**Pasa la política.** El cuarto argumento se añade como `--policy-file` a **toda**
ejecución del binario, y es lo que hace que la atestación, la frescura y la identidad
del firmante se verifiquen contra algo que viene de fuera del fichero en vez de
reportarse como no verificadas ([ADR-017](../../docs/adr/ADR-017-politica-raiz-de-confianza.md)).
Sin ella el sellado funciona y afirma menos, y lo dice en su salida
(`freshness.policy: false`, `signer.verified: false`). Si se configura una política y el
fichero no está, el sellado **no sigue sin ella**: lanza `SealEnvironmentError`.

> Hasta el 2026-09-19 este parámetro se guardaba y **no se pasaba al binario**: el
> sellado se hacía sin política aunque el integrador creyera haberla configurado
> (hallazgo alto de la auditoría externa de ese día). Ahora hay dos pruebas que lo
> sujetan: una mira la línea de comandos con un binario falso, y otra comprueba con el
> binario de verdad que `signer.verified` pasa a `true` y que una política de otro log
> sale con código 2.

**Pasa siempre `--idempotency-key`** (el quinto argumento). Es lo que hace que un
reintento tras un timeout no duplique el registro, y un ERP que reintenta es exactamente
el caso que lo hace falta ([ADR-020](../../docs/adr/ADR-020-idempotencia-y-atomicidad-del-sellado.md)).
La clave está acotada por tenant, así que `factura-001` es de cualquiera.

### La alarma de frescura: `onStale` es obligatorio

Si el testigo deja de contestar, la atestación envejece y Núcleo abre una **alarma de
frescura** que guarda en el propio ledger ([ADR-028](../../docs/adr/ADR-028-alarma-de-frescura-durable.md)).
El sellado **no se detiene**: un registro que no se sella se pierde, y una atestación
atrasada se recupera en el siguiente `sync`. Pero alguien tiene que enterarse, y en un
hosting compartido stderr no lo lee nadie. Para eso está el sexto argumento:

```php
$sealer = new Nucleo\Sealer($bin, $dir, $pass, $politica, 60,
    function (array $alert): void {
        // Tu canal: correo, WhatsApp, un ticket. Núcleo no envía nada por ti.
        mail('operaciones@tuempresa.ec', 'Núcleo: atestación vieja',
            "Sin atestación desde {$alert['stale_since']}. Revisa el testigo y el cron de sync.");
    });
```

- Se llama en **cada** operación —`seal`, `sealBytes`, `status`, `sync`, `alertStatus`—
  mientras la alarma esté **abierta y sin reconocer**, con el objeto `alert` de
  [docs/CLI-JSON.md](../../docs/CLI-JSON.md). Al menos una vez: si tu correo falla hoy,
  mañana vuelve a avisar.
- Deja de llamarse cuando alguien dice que se ha enterado:
  `$sealer->alertAck('nombre')`. Llámalo cuando el aviso se haya **entregado**, no dentro
  del hook: si el correo falla y ya la reconociste, nadie lo sabe.
- La alarma se cierra sola con el próximo `$sealer->sync($urlDelTestigo)` que salga bien.
  Con una política de varios testigos —la que queda tras sustituir uno—, di con cuál
  hablar: `$sealer->sync($urlDelTestigo, 'testigo.ejemplo.ec/w2')`.
- Si tu hook lanza una excepción, **no** sale de `seal()`: va al log de errores de PHP
  (`error_log`) y el sellado, que ya estaba hecho, se devuelve igual.
- `$r->alert` trae la alarma en cada resultado de sellado, o `null` con un binario
  anterior a ADR-028.

### Las supresiones: `onErasure`

Desde v0.4.0-alpha, cada supresión de contenido (`nucleo erase`, que exige la autorización de
la clave de supresión; [ADR-031](../../docs/adr/ADR-031-supresion.md) y
[ADR-032](../../docs/adr/ADR-032-autoridad-de-supresion.md)) abre otra alarma, que
viaja en el JSON como `erasure_alert`. El **séptimo argumento** es su hook, con la misma
semántica que `onStale`: en cada operación mientras haya supresiones sin reconocer, y un hook
que lanza va a `error_log` sin romper la operación.

```php
$sealer = new Nucleo\Sealer($bin, $dir, $pass, $politica, 60, $onStale,
    function (array $supresiones): void {
        mail('operaciones@tuempresa.ec', 'Núcleo: supresión de contenido',
            count($supresiones['open']) . ' supresión(es) sin reconocer. ¿Alguien la pidió?');
    });
```

`alertAck()` las reconoce a la vez que la alarma de frescura, y `$r->erasureAlert` las trae
en cada resultado de sellado (`null` con un binario anterior).

Este SDK **lee** `erasureKey` en la política y **no** comprueba autorizaciones de supresión:
no tiene función para ello ni usa los vectores de `testdata/vectors/erasure/`. Si una supresión
cuenta lo decide solo la CLI en Go (`nucleo reconcile`), como acota ADR-032; un tercero puede
comprobarla a mano con los recibos y la política (PROTOCOL.md §5.1).

¿Prefieres que el sellado **no** siga con la atestación vieja? Eso es otra cosa y la
decide cada integrador: `sealBytes(..., failOnStale: true)` —`--fail-on-stale` en la CLI—
no escribe y lanza `SealSyncError` (código 3, `errorClass` `transient`), para reintentar
con la misma clave después de un `sync`. Por omisión está desactivado.

### En hosting compartido

- El binario de Go es estático: se sube por FTP o por el gestor de ficheros, `chmod 0700`.
  No hay que compilar nada en el servidor.
- La passphrase va en un fichero en **modo 0600**, o **0640** con un grupo que solo lee
  (en un VPS, `root:www-data`: PHP la lee pero no puede cambiarla ni borrarla; ADR-029).
  El sellador se niega a seguir si otros pueden leerla o el grupo escribirla, y nunca la
  pasa por argumento —la lista de procesos la ve toda la máquina— ni por entorno, que en
  muchos paneles es legible.
- Si el proveedor tiene `proc_open` en `disable_functions`, o `/home` montado `noexec`,
  **no se puede sellar desde ahí** y el sellador lo dice con lo que hay que pedirle. No
  hay degradado silencioso: un sellador que sigue adelante sin sellar es lo peor que
  este producto puede hacer.

## El contrato de `--json`

El envoltorio no lee la salida de la CLI con casts: la lee con `Nucleo\Contract`, que
aplica la gramática de [docs/CLI-JSON.md](../../docs/CLI-JSON.md) campo por campo y
**falla cerrado** ([ADR-025](../../docs/adr/ADR-025-json-como-formato-de-cable.md)). Un
campo obligatorio ausente, un tipo que no es el suyo, un hash que no es hex de 64, una
salida truncada o un binario que escribe cualquier otra cosa dan `SealContractError`:

```php
try {
    $r = $sealer->sealBytes($xml, 'sri.factura.v1', $ruc, "factura-$n");
} catch (Nucleo\SealContractError $e) {
    // El binario no es el que este SDK espera: revisa el despliegue.
    // Hasta el 2026-09-19 esto no existía y aquí llegaba un SealResult con index = -1.
    throw $e;
}
```

Lo que sí se tolera es un campo que este SDK no conozca: un binario más nuevo puede
añadirlos y el envoltorio sigue andando. Son las dos mitades de la misma regla.

## La suite

```bash
php sdk/php/test/run.php
```

Corre contra los **mismos vectores compartidos** que Go y TypeScript
(`testdata/vectors/`): la hoja `leaf/v2`, Merkle de RFC 6962, canonicidad JCS, los 64
documentos de política y los 17 recibos. Sin PHPUnit, porque un paquete cuyo argumento es
"no necesitas instalar nada" no puede pedir composer para probarse.

El sellado de punta a punta se activa con `NUCLEO_BIN` apuntando al ejecutable:

```bash
NUCLEO_BIN=$(go build -o /tmp/nucleo ./cmd/nucleo && echo /tmp/nucleo) php sdk/php/test/run.php
```

Sin esa variable, la suite **avisa** de que esa parte no se comprobó en vez de callarse.

## El diferencial

PHP es el tercer verificador del diferencial desde el día uno (ADR-021 §F):

```bash
NUCLEO_DIFERENCIAL_OUT=/tmp/catalogo.json go test ./internal/receipt -run TestDiferencialGeneraCatalogo
cd sdk/ts && node scripts/diferencial.mjs /tmp/catalogo.json
```

Se busca `php` en el PATH, o en `$NUCLEO_PHP`, que puede llevar argumentos:

```bash
# WSL con el PHP de Windows, con sodium activado en la invocación
NUCLEO_PHP="/mnt/c/xampp/php/php.exe -d extension=php_sodium.dll" node scripts/diferencial.mjs /tmp/catalogo.json
```

Si no hay PHP, el diferencial lo dice y sigue con dos de tres. Lo que no hace es
callarse: una compuerta que no distingue "coinciden" de "no se comprobó" no es una
compuerta. Y con `NUCLEO_DIFERENCIAL_EXIGE_PHP=1` la ausencia deja de ser un aviso y
pasa a ser un fallo — es lo que pone el CI, donde el tercer verificador no es opcional.

## La huella de la política (desde v0.7.0-alpha)

La política te tiene que llegar por un canal que el emisor no pueda cambiar después, y lo que
se compara es su **huella**
([ADR-036](../../docs/adr/ADR-036-huella-de-la-politica.md), PROTOCOL 0.10-draft §3.4): 64
cifras hexadecimales que el emisor pone en un anexo del contrato firmado con su firma
electrónica. Solo depende del contenido de la política, no de espacios ni del orden.

```php
$h = Policy::fingerprint($textoDeLaPolitica);   // lanza VerifyError si la política no es válida
echo Policy::groupFingerprint($h);              // ocho grupos de ocho

// La huella del anexo, fijada en la configuración del ERP: si alguien cambia la política,
// los recibos dejan de verificar.
$r = Verifier::verify($recibo, $politica, ['expectedPolicyFingerprint' => $huellaDelAnexo]);
$r->policyFingerprint;   // siempre, si la política es válida
$r->reasons[0];          // 'policy_fingerprint_mismatch' si no coincide
```

La huella esperada se acepta como se copia de un PDF: con espacios, tabuladores, saltos de
línea y espacios no separables (U+00A0, U+202F) entre las cifras, en mayúsculas o minúsculas;
cualquier otra cosa deja el recibo inválido con un motivo que lo dice (`verify` no lanza).
Lo mismo con `f05812c5…77af51`, el SHA-256 de la etiqueta sola: es lo que da un cálculo cuya JCS
falló, nunca la huella de una política. Con una política inválida no hay huella
(`policyFingerprint` es `null`) ni «no coincide»: `reasons` dice qué le pasa a la política.

## La firma post-cuántica del log: `logMLDSA`

Desde 0.5.0-alpha.0 la política admite los dos miembros de PROTOCOL
0.8-draft, `logMLDSAKey` y `retiredErasureKeys`, con la gramática de Go: el mismo veredicto
y el mismo motivo en todos los vectores de política (`VerifyError::$reason`). Las claves
retiradas se leen y no se usan: este SDK no implementa supresión. El binario 0.5 imprime
`logMLDSAKey` en la política que propone `sync`, así que con él hace falta este SDK.

La firma ML-DSA-44 adicional del log (ADR-007) **no se verifica nunca** —no hay ML-DSA en
PHP— y `Result::$logMLDSA` lo dice, solo cuando el recibo vale:

- `'present-unverified'`: con `logMLDSAKey` en la política, hay al menos una línea de esa
  clave y todas miden 2420 bytes; `logMLDSANote` es «este verificador no implementa
  ML-DSA-44». Sin la clave, hay una línea a nombre del log con la forma de una ML-DSA-44.
  En los dos casos, **sin verificarla**. Para verificarla, el verificador de Go:
  `nucleo verify-receipt --receipt FICHERO --policy-file POLÍTICA`.
- `'absent'`: la política no fija la clave y no hay ninguna línea con esa forma.
- el recibo **no vale** (`logMLDSA` es `null`): la política fija la clave y el recibo no
  trae su línea, o trae una que no mide 2420 bytes; `reasons` dice cuál.

Una firma ML-DSA **alterada** de 2420 bytes vale aquí y no vale en `nucleo verify-receipt`:
es la única divergencia que el diferencial admite (ADR-034, decisión 5). La línea sigue
contando en `logAdditionalSignatures`, no como "clave desconocida", igual que en
TypeScript.

## Lo que este SDK NO hace

Abrir un ledger, el vault, SLIP-0039, `sync`, el testigo: son del emisor, y el emisor
tiene la CLI. Ni verificar la firma ML-DSA-44 del log (arriba).

## Licencia

Copyright (C) 2026 Sergio Iván Ullaguari Alvarado. AGPL-3.0-or-later, como el resto de Núcleo
([`LICENSE`](../../LICENSE)).
