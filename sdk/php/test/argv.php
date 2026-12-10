<?php

declare(strict_types=1);

// Qué línea de comandos construye el Sealer, comprobada con un binario FALSO.
//
// Es la prueba que faltaba y por la que el hallazgo alto de la auditoría del 2026-09-19
// llegó a existir: el constructor aceptaba una política, la guardaba, y ni seal() ni
// status() la pasaban al binario. Ninguna prueba miraba la línea de comandos, así que
// nada podía cazarlo — el sellado funcionaba, solo que sin raíz de confianza.
//
// El binario falso escribe su argv, un argumento por línea, y contesta un JSON válido.
// No hace falta un ledger, ni un vault, ni el binario de verdad para comprobar qué se le
// pide: solo hace falta mirar.

use Nucleo\SealEnvironmentError;
use Nucleo\Sealer;

/** entorno crea el despliegue falso y devuelve sus rutas. */
function entornoFalso(string $nombre): array
{
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'nucleo-argv-' . $nombre . '-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700, true);
    $ventanas = DIRECTORY_SEPARATOR === '\\';
    $bin = $dir . DIRECTORY_SEPARATOR . ($ventanas ? 'falso.cmd' : 'falso.sh');
    $argv = $dir . DIRECTORY_SEPARATOR . 'argv.txt';
    $salida = $dir . DIRECTORY_SEPARATOR . 'salida.json';

    if ($ventanas) {
        // UNA sola escritura, con la línea entera. La versión que escribía un argumento
        // por línea en un bucle se topó con "Acceso denegado" a partir del segundo
        // `>>`: algo del sistema —el antivirus, lo más probable— se queda un instante
        // con el fichero recién creado en Temp. Escribir una vez lo esquiva, y la prueba
        // no está aquí para pelearse con eso.
        $script = "@echo off\r\necho %* > \"%~dp0argv.txt\"\r\ntype \"%~dp0salida.json\"\r\n";
    } else {
        $script = "#!/bin/sh\nprintf '%s\\n' \"\$@\" > \"\$(dirname \"\$0\")/argv.txt\"\n"
            . "cat \"\$(dirname \"\$0\")/salida.json\"\n";
    }
    file_put_contents($bin, $script);
    if (!$ventanas) {
        chmod($bin, 0700);
    }
    // La salida del binario falso sale de los VECTORES DEL CONTRATO, no de una lista de
    // campos escrita aquí: `seal` y `status` mezclados en un objeto, que es legítimo
    // porque el contrato ignora lo que no conoce (ADR-025 §B). Así el falso contesta lo
    // que contesta la CLI de verdad, y si el contrato cambia, cambia aquí también.
    $vectores = dirname(__DIR__, 3) . '/testdata/vectors/cli-json';
    $deSeal = json_decode(json_decode(file_get_contents($vectores . '/valido-seal.json'), true)['stdout'], true);
    $deStatus = json_decode(json_decode(file_get_contents($vectores . '/valido-status-vacio.json'), true)['stdout'], true);
    file_put_contents($salida, json_encode(array_merge($deStatus, $deSeal)));

    $pass = $dir . DIRECTORY_SEPARATOR . 'pass.txt';
    file_put_contents($pass, "correcta caballo bateria grapa\n");
    $politica = $dir . DIRECTORY_SEPARATOR . 'politica.json';
    file_put_contents($politica, json_encode([
        'origin' => 'nucleoledger.com/pruebas',
        'logKey' => str_repeat('11', 32),
        'signerKey' => str_repeat('22', 32),
        'witnesses' => ['witness.example/w1' => str_repeat('33', 32)],
        'quorum' => 1,
    ]));
    if (!$ventanas) {
        chmod($pass, 0600);
    }
    return ['dir' => $dir, 'bin' => $bin, 'pass' => $pass, 'politica' => $politica, 'argv' => $argv];
}

/**
 * argvDe devuelve la línea de comandos que recibió el binario falso, como lista.
 *
 * Los dos sistemas escriben distinto y se leen distinto: Unix un argumento por línea,
 * Windows la línea entera —donde cmd.exe conserva las comillas que puso PHP—. Lo que la
 * prueba compara después es lo mismo en los dos.
 */
function argvDe(array $e): array
{
    $raw = file_get_contents($e['argv']);
    if ($raw === false) {
        return [];
    }
    $out = [];
    if (DIRECTORY_SEPARATOR === '\\') {
        preg_match_all('/"([^"]*)"|(\S+)/', trim($raw), $m, PREG_SET_ORDER);
        foreach ($m as $t) {
            $out[] = $t[1] !== '' ? $t[1] : ($t[2] ?? '');
        }
        return $out;
    }
    foreach (preg_split("/\r\n|\n|\r/", $raw) as $l) {
        if ($l !== '') {
            $out[] = $l;
        }
    }
    return $out;
}

function pruebasDeArgv(): void
{
    grupo('el Sealer construye la línea de comandos que dice construir');

    // ---- con política: el hallazgo alto ---------------------------------------------
    $e = entornoFalso('conpolitica');
    $sealer = new Sealer($e['bin'], $e['dir'], $e['pass'], $e['politica']);

    @unlink($e['argv']);
    $sealer->status();
    $argv = argvDe($e);
    comprueba('status: --policy-file va en la línea', in_array('--policy-file', $argv, true), implode(' ', $argv));
    $i = array_search('--policy-file', $argv, true);
    comprueba(
        'status: la ruta de la política viene detrás de la bandera',
        $i !== false && ($argv[$i + 1] ?? '') === $e['politica'],
        implode(' ', $argv)
    );
    // El orden NO es cosmético: --dir y --json son globales y van antes del subcomando;
    // --policy-file lo registra el subcomando y va después. Al revés, la CLI contesta
    // "subcomando desconocido" y el envoltorio parecería roto por otro motivo.
    $sub = array_search('status', $argv, true);
    comprueba('status: el subcomando va antes de --policy-file', $sub !== false && $i !== false && $sub < $i, implode(' ', $argv));
    comprueba('status: --dir y --json van antes del subcomando',
        array_search('--dir', $argv, true) < $sub && array_search('--json', $argv, true) < $sub, implode(' ', $argv));

    @unlink($e['argv']);
    $sealer->sealBytes('{"x":1}', 'sri.factura.v1', '1790012345001', 'factura-001');
    $argv = argvDe($e);
    $i = array_search('--policy-file', $argv, true);
    comprueba('seal: --policy-file va en la línea', $i !== false, implode(' ', $argv));
    comprueba('seal: con su ruta detrás', ($argv[$i + 1] ?? '') === $e['politica'], implode(' ', $argv));
    comprueba('seal: el subcomando va primero', ($argv[array_search('--json', $argv, true) + 1] ?? '') === 'seal', implode(' ', $argv));
    comprueba('seal: la clave de idempotencia se pasa', in_array('--idempotency-key', $argv, true) && in_array('factura-001', $argv, true), implode(' ', $argv));
    comprueba('seal: la passphrase va por FICHERO', in_array('--passphrase-file', $argv, true), implode(' ', $argv));
    // La passphrase misma no puede aparecer en argv: la lista de procesos la ve toda la
    // máquina. Es una promesa del README y aquí se comprueba, no se supone.
    comprueba('seal: la passphrase NO aparece en los argumentos',
        !in_array('correcta caballo bateria grapa', $argv, true), implode(' ', $argv));

    // `alert status` es un subcomando de DOS palabras: la política va detrás de las dos.
    // Con el orden de un subcomando normal quedaría entre ellas —`alert --policy-file X
    // status`— y la CLI contestaría con un error de uso (ADR-028).
    @unlink($e['argv']);
    $sealer->alertStatus();
    $argv = argvDe($e);
    $j = array_search('--json', $argv, true);
    comprueba('alert status: las dos palabras van juntas tras las globales',
        $j !== false && ($argv[$j + 1] ?? '') === 'alert' && ($argv[$j + 2] ?? '') === 'status', implode(' ', $argv));
    comprueba('alert status: --policy-file va detrás de las dos',
        $j !== false && array_search('--policy-file', $argv, true) === $j + 3, implode(' ', $argv));

    // sync con una política de varios testigos elige uno por nombre. El JSON del binario
    // falso no es el de sync, así que lo que conteste da igual: se mira la línea.
    foreach ([null, 'witness.example/w2'] as $nombre) {
        @unlink($e['argv']);
        try {
            $sealer->sync('https://testigo.example', $nombre);
        } catch (\Throwable $ex) {
            // el contrato de sync no se cumple con la salida falsa; no es lo que se prueba
        }
        $argv = argvDe($e);
        $k = array_search('--witness-name', $argv, true);
        if ($nombre === null) {
            comprueba('sync sin nombre: no pasa --witness-name', $k === false, implode(' ', $argv));
        } else {
            comprueba('sync con nombre: --witness-name y el nombre detrás',
                $k !== false && ($argv[$k + 1] ?? '') === $nombre, implode(' ', $argv));
            comprueba('sync con nombre: la política va también',
                in_array('--policy-file', $argv, true), implode(' ', $argv));
        }
    }

    // ---- un binario que muere sin contestar no da un veredicto ----------------------
    // Con memoria virtual limitada por debajo de ~800 MiB, el runtime de Go muere antes
    // de escribir nada y sale con 2 —medido con el binario publicado de v0.2.0-alpha—.
    // 2 es «la verificación falló» en el contrato: leído por el código, un límite de
    // memoria del hosting se escalaría como incidente de integridad.
    $m = entornoFalso('muere');
    $ventanas = DIRECTORY_SEPARATOR === '\\';
    file_put_contents($m['bin'], $ventanas
        ? "@echo off\r\necho fatal error: out of memory allocating heap arena map 1>&2\r\nexit /b 2\r\n"
        : "#!/bin/sh\necho 'fatal error: out of memory allocating heap arena map' >&2\nexit 2\n");
    if (!$ventanas) {
        chmod($m['bin'], 0700);
    }
    try {
        (new Sealer($m['bin'], $m['dir'], $m['pass']))->status();
        comprueba('muere sin contestar: lanza', false, 'no lanzó');
    } catch (Nucleo\SealEnvironmentError $ex) {
        comprueba('muere sin contestar: es un fallo del ENTORNO, no de integridad', true);
        comprueba('muere sin contestar: el mensaje dice que es la memoria y qué pedir',
            str_contains($ex->getMessage(), 'memoria virtual') && str_contains($ex->getMessage(), 'OPERACION.md'),
            $ex->getMessage());
    } catch (\Throwable $ex) {
        comprueba('muere sin contestar: es un fallo del ENTORNO, no de integridad', false,
            'lanzó ' . get_class($ex) . ': ' . $ex->getMessage());
    }

    // ---- el código de salida es el de la CLI, también en PHP 8.1/8.2 POSIX -----------
    // Antes de PHP 8.3, en Linux y macOS, proc_close() devolvía -1 tras proc_get_status y el
    // Sealer lanzaba aunque la CLI contestara bien (Sprint 49; run #130 de sdk-php-minima).
    // Aquí, en Windows o en 8.3, estas comprobaciones no se ponen rojas: el guardián es el
    // job sdk-php-minima del CI, en 8.1. Una respuesta de error con 3 y con 2 tiene que dar
    // la excepción de ESE código, no la de un -1.
    foreach ([3 => Nucleo\SealSyncError::class, 2 => Nucleo\SealIntegrityError::class] as $codigo => $clase) {
        $c = entornoFalso('codigo' . $codigo);
        $json = '{"ok":false,"error":"fallo de prueba","error_class":"transient"}';
        file_put_contents($c['bin'], $ventanas
            ? "@echo off\r\necho " . $json . "\r\nexit /b " . $codigo . "\r\n"
            : "#!/bin/sh\nprintf '%s\\n' '" . $json . "'\nexit " . $codigo . "\n");
        if (!$ventanas) {
            chmod($c['bin'], 0700);
        }
        try {
            (new Sealer($c['bin'], $c['dir'], $c['pass']))->status();
            comprueba('sale con ' . $codigo . ': lanza', false, 'no lanzó');
        } catch (Nucleo\SealError $ex) {
            comprueba('sale con ' . $codigo . ': ' . $clase . ', exitCode ' . $codigo . ', errorClass transient',
                get_class($ex) === $clase && $ex->exitCode === $codigo && $ex->errorClass === 'transient'
                    && $ex->getMessage() === 'fallo de prueba',
                get_class($ex) . ' exitCode=' . $ex->exitCode . ' errorClass=' . $ex->errorClass . ': ' . $ex->getMessage());
        }
        borrarArbol($c['dir']);
    }
    // Y con 0 y un JSON válido, no lanza: lo que rompía en 8.1 (status() de arriba ya lo
    // ejercita; aquí, dicho).
    $c0 = entornoFalso('codigo0');
    try {
        (new Sealer($c0['bin'], $c0['dir'], $c0['pass']))->status();
        comprueba('sale con 0 y contesta: no lanza', true);
    } catch (\Throwable $ex) {
        comprueba('sale con 0 y contesta: no lanza', false, get_class($ex) . ': ' . $ex->getMessage());
    }
    borrarArbol($c0['dir']);

    // ---- sin política: no se inventa ninguna ---------------------------------------
    $e2 = entornoFalso('sinpolitica');
    (new Sealer($e2['bin'], $e2['dir'], $e2['pass']))->status();
    $argv2 = argvDe($e2);
    comprueba('sin política: no aparece --policy-file', !in_array('--policy-file', $argv2, true), implode(' ', $argv2));

    // ---- --no-encrypt -------------------------------------------------------------
    @unlink($e2['argv']);
    (new Sealer($e2['bin'], $e2['dir'], $e2['pass']))->sealBytes('{"x":2}', 't.v1', 'T1', null, false);
    $argv3 = argvDe($e2);
    comprueba('--no-encrypt se pasa cuando se pide', in_array('--no-encrypt', $argv3, true), implode(' ', $argv3));
    comprueba('sin clave de idempotencia no se pasa la bandera', !in_array('--idempotency-key', $argv3, true), implode(' ', $argv3));

    // ---- la política que no está no se ignora -------------------------------------
    // Seguir sin ella sería volver al hallazgo por otro camino: el integrador pidió una
    // raíz de confianza y el sellado se haría sin verificar nada.
    try {
        (new Sealer($e2['bin'], $e2['dir'], $e2['pass'], $e2['dir'] . '/no-existe.json'))->status();
        comprueba('una política que no existe aborta el sellado', false, 'debería haber lanzado');
    } catch (SealEnvironmentError $ex) {
        comprueba('una política que no existe aborta el sellado',
            str_contains($ex->getMessage(), 'no hay fichero de política'), $ex->getMessage());
    }

    borrarArbol($e['dir']);
    borrarArbol($e2['dir']);
}
