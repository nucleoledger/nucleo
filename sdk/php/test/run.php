<?php

declare(strict_types=1);

// La suite del SDK de PHP: los MISMOS vectores compartidos que verifican Go y
// TypeScript (testdata/vectors/), sin PHPUnit y sin composer.
//
// Sin PHPUnit a propósito: este paquete existe para no pedirle dependencias a nadie, y
// una suite que necesita composer para correr contradice al paquete que prueba. Lo que
// hace falta de un framework de test —comparar, contar y salir con código— son treinta
// líneas.
//
// Uso:  php sdk/php/test/run.php

require __DIR__ . '/../autoload.php';

use Nucleo\Bytes;
use Nucleo\Jcs;
use Nucleo\Merkle;
use Nucleo\Policy;
use Nucleo\Receipt;
use Nucleo\Verifier;
use Nucleo\VerifyError;

$vectores = dirname(__DIR__, 3) . '/testdata/vectors';
$fallos = [];
$pasan = 0;
$grupoActual = '';

function grupo(string $n): void
{
    global $grupoActual;
    $grupoActual = $n;
    printf("\n%s\n", $n);
}

function comprueba(string $caso, bool $ok, string $detalle = ''): void
{
    global $fallos, $pasan, $grupoActual;
    if ($ok) {
        $pasan++;
        return;
    }
    $fallos[] = sprintf('%s · %s%s', $grupoActual, $caso, $detalle === '' ? '' : ': ' . $detalle);
    printf("  ✘ %s %s\n", $caso, $detalle);
}

function igual(string $caso, $esperado, $obtenido): void
{
    comprueba($caso, $esperado === $obtenido, sprintf('esperado %s, obtenido %s', json_encode($esperado), json_encode($obtenido)));
}

function leerJSON(string $path): array
{
    $raw = file_get_contents($path);
    if ($raw === false) {
        throw new RuntimeException('no se pudo leer ' . $path);
    }
    $d = json_decode($raw, true);
    if (!is_array($d)) {
        throw new RuntimeException('JSON inválido en ' . $path);
    }
    return $d;
}

/**
 * politicaDelVector traduce la política de un vector al FORMATO DE CABLE.
 *
 * Los vectores la escriben en snake_case porque son un fichero de datos del proyecto;
 * la política de PROTOCOL.md §3.2 usa camelCase. Los tests de TypeScript hacen la misma
 * traducción. Que el verificador RECHACE la forma snake_case es lo correcto: un miembro
 * desconocido invalida la política (ADR-018).
 */
function politicaDelVector(array $p, bool $conClaveMLDSA = true): array
{
    $out = ['origin' => $p['origin'], 'logKey' => $p['log_key']];
    if (($p['signer_key'] ?? '') !== '') {
        $out['signerKey'] = $p['signer_key'];
    }
    // La clave ML-DSA-44 del log, si el vector la fija (Sprint 32, ADR-034).
    if ($conClaveMLDSA && ($p['log_mldsa_key'] ?? '') !== '') {
        $out['logMLDSAKey'] = $p['log_mldsa_key'];
    }
    $out['witnesses'] = $p['witnesses'];
    $out['quorum'] = $p['quorum'];
    return $out;
}

/**
 * motivoMLDSA traduce las razones de un rechazo al motivo de los vectores, solo para los
 * dos de ML-DSA. Son frases fijas del verificador: si cambian, esta suite lo nota.
 */
function motivoMLDSA(array $reasons): string
{
    foreach ($reasons as $r) {
        if (str_starts_with($r, 'la firma post-cuántica del log (ML-DSA-44) de la clave que fija la política mide ')) {
            return 'mldsa_signature_invalid';
        }
    }
    if (in_array('la política fija la clave ML-DSA-44 del log (logMLDSAKey) y el checkpoint no trae su firma', $reasons, true)) {
        return 'mldsa_signature_missing';
    }
    return '';
}

/**
 * motivoBase64 traduce las razones de un rechazo al motivo de los vectores invalido-b64-*
 * (Sprint 38b). Son frases fijas del verificador, las mismas en TypeScript.
 */
function motivoBase64(array $reasons): string
{
    $r = implode(' | ', $reasons);
    if (str_contains($r, 'la nota contiene caracteres de control')) {
        return 'note_control_character';
    }
    if (str_contains($r, 'la firma del emisor dice ser de')) {
        return 'receipt_signer_name';
    }
    if (str_contains($r, 'base64 canónico') || str_contains($r, 'base64 no canónico')) {
        return 'noncanonical_base64';
    }
    return '';
}

// ---------------------------------------------------------------- leaf/v2
grupo('hoja leaf/v2 (testdata/vectors/leaf/v2.json)');
$leaf = leerJSON($vectores . '/leaf/v2.json');
igual('regla', 'leaf/v2', $leaf['leaf_rule']);
foreach ($leaf['cases'] as $c) {
    $hash = Bytes::hexToBin($c['hash_hex']);
    $sig = Bytes::hexToBin($c['signature_hex']);
    comprueba('hoja ' . $c['name'] . ': leaf_data', $hash . $sig === Bytes::hexToBin($c['leaf_data_hex']));
    igual('hoja ' . $c['name'] . ': leaf_hash', $c['leaf_hash_hex'], Bytes::binToHex(Merkle::leafHash($hash . $sig)));
}

// ---------------------------------------------------------------- Merkle
grupo('Merkle RFC 6962 (testdata/vectors/merkle/rfc6962)');
$hojas = leerJSON($vectores . '/merkle/rfc6962/leaves.json')['leaves_hex'];
$raices = leerJSON($vectores . '/merkle/rfc6962/roots.json')['roots_hex'];
$pruebas = leerJSON($vectores . '/merkle/rfc6962/inclusion.json')['proofs'];
foreach ($pruebas as $p) {
    $data = $hojas[$p['leaf_index']] === '' ? '' : Bytes::hexToBin($hojas[$p['leaf_index']]);
    $nodos = array_map(static fn(string $h): string => Bytes::hexToBin($h), $p['proof_hex']);
    $root = Bytes::hexToBin($raices[$p['tree_size'] - 1]);
    $caso = sprintf('inclusión m=%d n=%d', $p['leaf_index'], $p['tree_size']);
    comprueba($caso, Merkle::verifyInclusion($data, $p['leaf_index'], $p['tree_size'], $nodos, $root));
    // Y la misma prueba con un nodo de más: sobrar es tan inválido como faltar.
    comprueba(
        $caso . ' + nodo de relleno',
        !Merkle::verifyInclusion($data, $p['leaf_index'], $p['tree_size'], array_merge($nodos, [str_repeat("\x00", 32)]), $root)
    );
}

// ---------------------------------------------------------------- JCS
grupo('canonicidad JCS (testdata/vectors/jcs)');
// utf16-key-order es EL vector que importa aquí: el orden de claves de RFC 8785 es por
// unidades de código UTF-16, no por puntos de código, y es lo que separa una
// implementación correcta de una que "parece" correcta con claves ASCII.
$canon = file_get_contents($vectores . '/jcs/utf16-key-order/canonical.json');
$input = file_get_contents($vectores . '/jcs/utf16-key-order/input.json');
comprueba('utf16-key-order: la forma canónica se reconoce', Jcs::isCanonical(rtrim($canon, "\n")));
comprueba('utf16-key-order: el otro orden se rechaza', !Jcs::isCanonical(rtrim($input, "\n")));

// rfc8785-3.2.3 es el vector de NÚMEROS, y este verificador no los juzga: canonicalizar
// un número con fracción o exponente exige el algoritmo de RFC 8785 §3.2.2.3, que es la
// parte difícil y la que más se equivoca. Un header solo lleva cadenas y un entero
// (PROTOCOL.md §1), así que se RECHAZA en vez de adivinarse —lo mismo que hace
// TypeScript—. Se comprueba que se rechaza, para que nadie lo lea como un olvido.
$numeros = rtrim(file_get_contents($vectores . '/jcs/rfc8785-3.2.3/canonical.json'), "\n");
comprueba('rfc8785-3.2.3: los números con fracción o exponente no se juzgan', !Jcs::isCanonical($numeros));
foreach ([
    ['{"a":1,"b":"x"}', true],
    ['{"b":1,"a":2}', false],
    ['{"a": 1}', false],
    ['{"a":1,"a":2}', false],
    ['{"a":01}', false],
    ['{"a":1.0}', false],
    ['{"a":1e2}', false],
    ['[1,2]', false],
    ['{"\\u00e9":1}', false], // el escape alternativo de é no es la forma mínima
    ['{"é":1}', true],
    ['{}', true],
    ['{"a":1} ', false],
    ['', false],
] as [$txt, $want]) {
    igual('canónico ' . json_encode($txt), $want, Jcs::isCanonical($txt));
}

// ---------------------------------------------------------------- política
grupo('política, formato de cable (testdata/vectors/policy)');
$n = 0;
$n08 = 0;
foreach (glob($vectores . '/policy/*.json') as $f) {
    $v = leerJSON($f);
    $n++;
    $ok = true;
    $err = '';
    $motivo = '';
    try {
        Policy::fromText($v['text']);
    } catch (VerifyError $e) {
        $ok = false;
        $err = $e->getMessage();
        $motivo = $e->reason;
    }
    // "requires": "0.8-draft" (ADR-033, ADR-034): desde el Sprint 32 (Sprint D) este SDK
    // implementa esa gramática, la de Go. El MISMO veredicto y el MISMO motivo —el
    // "reason" del vector— para todos, 0.8-draft o no.
    $exige = $v['requires'] ?? '';
    if ($exige !== '' && $exige !== '0.8-draft') {
        comprueba('política ' . $v['name'], false, 'requires ' . $exige . ': versión que este test no conoce');
        continue;
    }
    if ($exige === '0.8-draft') {
        $n08++;
    }
    comprueba(
        'política ' . $v['name'],
        $ok === $v['valid'] && ($ok || $motivo === $v['reason']),
        $v['valid'] ? 'debería valer y dice: ' . $err : sprintf('debería fallar por %s y dice %s (%s)', $v['reason'], $motivo === '' ? '(sin motivo)' : $motivo, $err)
    );
}
igual('hay 134 vectores de política', 134, $n);
igual('58 de ellos de la 0.8-draft', 58, $n08);
$dos = Policy::fromText(leerJSON($vectores . '/policy/valida-con-los-dos-miembros.json')['text']);
$doc = json_decode(leerJSON($vectores . '/policy/valida-con-los-dos-miembros.json')['text'], true);
igual('política 0.8-draft: logMLDSAKey leída', $doc['logMLDSAKey'], $dos->logMLDSAKey);
$cortes = [];
foreach ($dos->retiredErasureKeys ?? [] as $r) {
    $cortes[$r['key']] = $r['cutoff'];
}
igual('política 0.8-draft: retiredErasureKeys leídas', $doc['retiredErasureKeys'], $cortes);
$max = Policy::fromText(leerJSON($vectores . '/policy/valida-retirada-corte-maximo.json')['text']);
igual('política 0.8-draft: el corte máximo, 2^53 − 1', [9007199254740991], array_column($max->retiredErasureKeys ?? [], 'cutoff'));

// ---------------------------------------------------------------- recibos
grupo('recibos receipt@v2 (testdata/vectors/receipt)');
$n = 0;
$nb64 = 0;
foreach (glob($vectores . '/receipt/*.json') as $f) {
    $v = leerJSON($f);
    $n++;
    // "requires": "0.8-draft" (ADR-034 §F): la política fija log_mldsa_key, y desde el
    // Sprint 32 (Sprint D) el veredicto es el que el vector declara para "php"; "valid"
    // es el de Go. PHP NUNCA dice "verified".
    $exige = $v['requires'] ?? '';
    $w = ['valid' => $v['valid']];
    if ($exige === '0.8-draft') {
        $w = $v['verdicts']['php'];
        $v['valid'] = $w['valid'];
    } elseif ($exige !== '') {
        comprueba('recibo ' . $v['name'], false, 'requires ' . $exige . ': versión que este test no conoce');
        continue;
    }
    $r = Verifier::verify($v['receipt'], politicaDelVector($v['policy']));
    comprueba(
        'recibo ' . $v['name'],
        $r->valid === $v['valid'],
        sprintf('esperado valid=%s; razones: %s', var_export($v['valid'], true), implode(' | ', $r->reasons))
    );
    comprueba('recibo ' . $v['name'] . ': nunca verified', $r->logMLDSA !== 'verified');
    if (isset($w['reason'])) {
        igual('recibo ' . $v['name'] . ': motivo', $w['reason'], motivoMLDSA($r->reasons));
    }
    if (isset($w['log_mldsa'])) {
        igual('recibo ' . $v['name'] . ': logMLDSA', $w['log_mldsa'], $r->logMLDSA);
    }
    // Los de base64 (Sprint 38b), con el motivo del vector: el mismo en Go, TS y la página.
    if (str_starts_with($v['name'], 'invalido-b64-')) {
        $nb64++;
        igual('recibo ' . $v['name'] . ': motivo', $v['reason'], motivoBase64($r->reasons));
    }
    if ($exige === '0.8-draft') {
        // Y sin la clave en la política, el veredicto de without_log_mldsa_key.
        $sin = Verifier::verify($v['receipt'], politicaDelVector($v['policy'], false));
        $ws = $v['verdicts']['without_log_mldsa_key'];
        igual('recibo ' . $v['name'] . ' sin logMLDSAKey: valid', $ws['valid'], $sin->valid);
        igual('recibo ' . $v['name'] . ' sin logMLDSAKey: logMLDSA', $ws['log_mldsa'] ?? null, $sin->logMLDSA);
    }
    if (!$v['valid']) {
        igual('recibo ' . $v['name'] . ': logMLDSA de un recibo que no vale', null, $r->logMLDSA);
        continue;
    }
    igual('recibo ' . $v['name'] . ': tiempo declarado', $v['declared_time'], $r->declaredTime ?? '');
    igual('recibo ' . $v['name'] . ': tiempo demostrable', $v['provable_time'], $r->provableTime ?? '');
    igual('recibo ' . $v['name'] . ': índice', $v['block_index'], $r->blockIndex);
    // El dato de hoja y la firma del bloque son los del vector: si el verificador los
    // recompusiera de otra manera, la inclusión no habría verificado.
    igual('recibo ' . $v['name'] . ': regla de hoja', 'leaf/v2', $v['leaf_rule']);
}
igual('de ellos, 20 invalido-b64-*', 20, $nb64);
igual('hay 47 vectores de recibo (el 27.º, valido-anulacion: ADR-035; del 28.º al 47.º, los invalido-b64-* del Sprint 38b)', 47, $n);

// La clave ML-DSA-44 del log fijada (Sprint 32, ADR-034 decisión 5, opción B).
grupo('la clave ML-DSA-44 del log fijada en la política');
$fijada = leerJSON($vectores . '/receipt/valido-mldsa-fijada-verificada.json');
// El key ID lo dio, el 2026-11-08, SHA-256 de origin ‖ "\n" ‖ 0xff ‖ el identificador ‖
// "\n" ‖ la clave, con hashlib y con sha256sum: calculado fuera de este SDK.
igual(
    'key ID de la clave fijada: f2c2d51c',
    'f2c2d51c',
    sprintf('%08x', Receipt::mldsaKeyId($fijada['policy']['origin'], (string) Bytes::hexToBin($fijada['policy']['log_mldsa_key'])))
);
$r = Verifier::verify($fijada['receipt'], politicaDelVector($fijada['policy']));
igual('con la clave: present-unverified', 'present-unverified', $r->logMLDSA);
igual('con la clave: el motivo', 'este verificador no implementa ML-DSA-44', $r->logMLDSANote);
$lineas = explode("\n", $fijada['receipt']);
$sinEd = [];
foreach ($lineas as $l) {
    if (!(str_starts_with($l, '— ' . $fijada['policy']['origin'] . ' ') && strlen($l) < 200)) {
        $sinEd[] = $l;
    }
}
$r = Verifier::verify(implode("\n", $sinEd), politicaDelVector($fijada['policy']));
comprueba(
    'la Ed25519 del log sigue siendo obligatoria con la clave ML-DSA fijada',
    count($sinEd) === count($lineas) - 1 && !$r->valid && in_array('el checkpoint no está firmado por la clave del log', $r->reasons, true),
    implode(' | ', $r->reasons)
);

// El exploit del recibo de ADR-017, tal como se ejecutó: bloques re-firmados con una clave
// ajena bajo el checkpoint real. Se rechaza por signerKey; y con la clave del header la
// misma prueba verifica, que es lo que demuestra que no cae por otra vía.
$ajeno = leerJSON($vectores . '/receipt/invalido-bloque-de-clave-ajena.json');
$r = Verifier::verify($ajeno['receipt'], politicaDelVector($ajeno['policy']));
comprueba(
    'recibo de un bloque de clave ajena (ADR-017): rechazado por signerKey',
    !$r->valid && in_array('el bloque no está firmado por la clave del emisor que fija la política (signerKey)', $r->reasons, true),
    'razones: ' . implode(' | ', $r->reasons)
);
$m = [];
preg_match('/"signer_pubkey":"([0-9a-f]{64})"/', $ajeno['receipt'], $m);
$conAjena = politicaDelVector(array_merge($ajeno['policy'], ['signer_key' => $m[1] ?? '']));
$r = Verifier::verify($ajeno['receipt'], $conAjena);
comprueba(
    'recibo de un bloque de clave ajena (ADR-017): con signerKey = la clave del header, verifica',
    ($m[1] ?? '') !== $ajeno['policy']['signer_key'] && $r->valid,
    'razones: ' . implode(' | ', $r->reasons)
);

// ---------------------------------------------------------------- no lanza nunca
grupo('la huella de la política (testdata/vectors/policy-fingerprint, ADR-036)');
// Lo esperado se LEE de los vectores, que calcula generar.py con una JCS independiente y
// hashlib: nada se recalcula con el código bajo prueba.
$huellas = leerJSON($vectores . '/policy-fingerprint/fingerprint.json');
igual('huella: requires', '0.10-draft', $huellas['requires']);
igual('huella: casos', 51, count($huellas['cases']));
foreach ($huellas['cases'] as $c) {
    if (!$c['valid']) {
        $motivo = null;
        try {
            Policy::fingerprint($c['text']);
        } catch (VerifyError $e) {
            $motivo = $e->reason;
        }
        igual('huella ' . $c['name'] . ': inválida, sin huella', $c['reason'], $motivo);
        continue;
    }
    try {
        $pol = Policy::fromText($c['text']);
        igual('huella ' . $c['name'], $c['fingerprint'], Policy::fingerprint($c['text']));
        igual('jcs ' . $c['name'], $c['jcs'], $pol->canonical());
    } catch (VerifyError $e) {
        comprueba('huella ' . $c['name'], false, $e->getMessage());
    }
}
$norm = leerJSON($vectores . '/policy-fingerprint/normalizacion.json');
igual('normalización: casos', 25, count($norm['cases']));
foreach ($norm['cases'] as $c) {
    try {
        $n = Policy::normalizeFingerprint($c['input']);
        comprueba('normaliza ' . $c['name'], $c['valid'] && $n === $c['normalized'], 'dio ' . $n);
    } catch (InvalidArgumentException $e) {
        comprueba('normaliza ' . $c['name'], !$c['valid'], $e->getMessage());
    }
}
// UTF-8 inválido no se normaliza (H4 de la revisión B del 2026-12-09): quitar los separadores
// por bytes formaba un NBSP con los restos y lo quitaba también. Los vectores JSON no pueden
// llevar bytes inválidos; van aquí.
$h64 = str_repeat('ab', 32);
foreach (["\xC2 \xA0", "\xE2\x80\xC2\xA0\xAF"] as $basura) {
    foreach ([$basura . $h64, substr($h64, 0, 32) . $basura . substr($h64, 32)] as $mal) {
        try {
            Policy::normalizeFingerprint($mal);
            comprueba('normaliza: UTF-8 inválido (' . bin2hex($basura) . ') es huella mal formada', false, 'la aceptó');
        } catch (InvalidArgumentException $e) {
            comprueba('normaliza: UTF-8 inválido (' . bin2hex($basura) . ') es huella mal formada', str_contains($e->getMessage(), 'huella mal formada'), $e->getMessage());
        }
    }
}
igual('groupFingerprint', '9c2dbd81 5a5c2a1a efbd5d22 db3f81c9 282e7d0d de32c90c 664ea4b2 c5a4463a',
    Policy::groupFingerprint('9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a'));

// verify y la huella esperada (ADR-036, aceptación 2). La huella de la política de
// valido-1-cosignature, calculada FUERA del código con la receta de ADR-036.
$huellaBuena = '78f7432a5e649461bfbd22295d63d36a9d71e0289560addd3fb80f0271a40528';
$vb = leerJSON($vectores . '/receipt/valido-1-cosignature.json');
$vm = leerJSON($vectores . '/receipt/invalido-cosignature-duplicada.json');
$pb = politicaDelVector($vb['policy'], false);
$r = Verifier::verify($vb['receipt'], $pb);
comprueba('verify: policyFingerprint en el resultado', $r->valid && $r->policyFingerprint === $huellaBuena, (string) $r->policyFingerprint);
$r = Verifier::verify($vb['receipt'], Policy::fromText(json_encode($pb)));
igual('verify: policyFingerprint de una Policy leída', $huellaBuena, $r->policyFingerprint);
$tecleada = strtoupper(substr($huellaBuena, 0, 32)) . "\n" . substr($huellaBuena, 32, 8) . "\xC2\xA0" . substr($huellaBuena, 40);
$r = Verifier::verify($vb['receipt'], $pb, ['expectedPolicyFingerprint' => $tecleada]);
comprueba('verify: con la huella esperada copiada de un PDF, vale', $r->valid, implode(' | ', $r->reasons));
$r = Verifier::verify($vb['receipt'], $pb, ['expectedPolicyFingerprint' => str_repeat('0', 64)]);
comprueba('verify: con otra huella, policy_fingerprint_mismatch',
    !$r->valid && $r->reasons === ['policy_fingerprint_mismatch'] && $r->policyFingerprint === $huellaBuena && $r->blockIndex === null,
    json_encode($r->reasons));
$r = Verifier::verify($vm['receipt'], politicaDelVector($vm['policy'], false), ['expectedPolicyFingerprint' => str_repeat('0', 64)]);
comprueba('verify: recibo malo y huella distinta, los dos motivos',
    !$r->valid && count($r->reasons) === 2 && $r->reasons[0] === Policy::FINGERPRINT_MISMATCH, json_encode($r->reasons));
foreach (['1234', substr($huellaBuena, 0, 16), '0x' . substr($huellaBuena, 2), substr($huellaBuena, 0, 32) . '-' . substr($huellaBuena, 32)] as $mal) {
    $r = Verifier::verify($vb['receipt'], $pb, ['expectedPolicyFingerprint' => $mal]);
    comprueba('verify: huella esperada mal formada (' . $mal . ')',
        !$r->valid && str_contains($r->reasons[0] ?? '', 'no es una huella') && !in_array(Policy::FINGERPRINT_MISMATCH, $r->reasons, true));
}
$r = Verifier::verify($vb['receipt'], array_merge($pb, ['quorum' => 0]));
comprueba('verify: política inválida, policyFingerprint null', !$r->valid && $r->policyFingerprint === null);
// fromArray admite cualquier nombre de testigo (N1 de la revisión B del 2026-12-09):
// json_encode convertía ['0' => K] en una lista. La misma huella por fromArray que por fromText.
$conCero = ['origin' => 'o.example/log', 'logKey' => str_repeat('11', 32), 'witnesses' => ['0' => str_repeat('22', 32)], 'quorum' => 1];
$textoCero = '{"origin":"o.example/log","logKey":"' . str_repeat('11', 32) . '","witnesses":{"0":"' . str_repeat('22', 32) . '"},"quorum":1}';
try {
    igual('fromArray: testigo "0", la misma huella que fromText', Policy::fromText($textoCero)->getFingerprint(), Policy::fromArray($conCero)->getFingerprint());
} catch (\Throwable $e) {
    comprueba('fromArray: testigo "0", la misma huella que fromText', false, $e->getMessage());
}
$conRetiradaCero = $conCero + ['retiredErasureKeys' => [str_repeat('33', 32) => 7]];
$textoRetirada = '{"origin":"o.example/log","logKey":"' . str_repeat('11', 32) . '","witnesses":{"0":"' . str_repeat('22', 32) . '"},"quorum":1,"retiredErasureKeys":{"' . str_repeat('33', 32) . '":7}}';
try {
    igual('fromArray: con retiredErasureKeys, la misma huella que fromText', Policy::fromText($textoRetirada)->getFingerprint(), Policy::fromArray($conRetiradaCero)->getFingerprint());
} catch (\Throwable $e) {
    comprueba('fromArray: con retiredErasureKeys, la misma huella que fromText', false, $e->getMessage());
}
// Sin huella no hay «no coincide» (H7 de la revisión B del 2026-12-09).
foreach ([$huellaBuena, str_repeat('0', 64)] as $esperada) {
    $r = Verifier::verify($vb['receipt'], array_merge($pb, ['quorum' => 0]), ['expectedPolicyFingerprint' => $esperada]);
    comprueba('verify: política inválida con huella esperada, sin policy_fingerprint_mismatch',
        !$r->valid && $r->policyFingerprint === null && !in_array(Policy::FINGERPRINT_MISMATCH, $r->reasons, true)
            && str_contains($r->reasons[0] ?? '', 'la política no se pudo leer'),
        json_encode($r->reasons));
}
$r = Verifier::verify($vb['receipt'], array_merge($pb, ['quorum' => 0]), ['expectedPolicyFingerprint' => '1234']);
comprueba('verify: política inválida y huella mal formada, error de uso',
    !$r->valid && str_contains($r->reasons[0] ?? '', 'no es una huella'), json_encode($r->reasons));

// Una sola política por verificación (enmienda de ADR-036 del 2026-12-09). Las propiedades
// de Policy son readonly: escribir cualquiera, o añadir un testigo a la lista, lanza \Error
// —un array de PHP se copia como valor, así que readonly cubre también su contenido—, y la
// huella y el veredicto de esa Policy no cambian.
$pol = Policy::fromText(json_encode($pb));
$antes = Verifier::verify($vb['receipt'], $pol, ['expectedPolicyFingerprint' => $huellaBuena]);
comprueba('readonly: el veredicto de partida vale', $antes->valid, implode(' | ', $antes->reasons));
$escrituras = [
    'origin' => static function (Policy $p): void { $p->origin = 'otro.example/log'; },
    'logKey' => static function (Policy $p): void { $p->logKey = str_repeat('22', 32); },
    'signerKey' => static function (Policy $p): void { $p->signerKey = null; },
    'erasureKey' => static function (Policy $p): void { $p->erasureKey = str_repeat('33', 32); },
    'retiredErasureKeys' => static function (Policy $p): void { $p->retiredErasureKeys = [['key' => str_repeat('44', 32), 'cutoff' => 1]]; },
    'logMLDSAKey' => static function (Policy $p): void { $p->logMLDSAKey = null; },
    'witnesses' => static function (Policy $p): void { $p->witnesses = [['name' => 'otro.example', 'key' => str_repeat('11', 32)]]; },
    'witnesses[]' => static function (Policy $p): void { $p->witnesses[] = ['name' => 'otro.example', 'key' => str_repeat('11', 32)]; },
    'quorum' => static function (Policy $p): void { $p->quorum = 0; },
];
foreach ($escrituras as $prop => $escribe) {
    $lanzo = '';
    try {
        $escribe($pol);
    } catch (\Error $e) {
        $lanzo = $e->getMessage();
    }
    comprueba('readonly: escribir ' . $prop . ' lanza Error', str_contains($lanzo, 'readonly'), $lanzo === '' ? 'no lanzó' : $lanzo);
}
igual('readonly: la huella no cambia', $huellaBuena, $pol->getFingerprint());
igual('readonly: el quorum no cambia', 1, $pol->quorum);
igual('readonly: los testigos no cambian', ['witness.example/w1'], array_column($pol->witnesses, 'name'));
$despues = Verifier::verify($vb['receipt'], $pol, ['expectedPolicyFingerprint' => $huellaBuena]);
igual('readonly: el veredicto no cambia', $antes->toArray(), $despues->toArray());

grupo('el verificador no lanza con ninguna entrada');
$politica = politicaDelVector(leerJSON($vectores . '/receipt/valido-1-cosignature.json')['policy']);
$basura = [
    '',
    "\x00\x01\x02",
    Receipt::MAGIC,
    Receipt::MAGIC . "\n" . Receipt::SEPARATOR . "\n",
    Receipt::MAGIC_V1 . "\ndestinatario      : X\n" . Receipt::SEPARATOR . "\n{}\n",
    str_repeat('a', 100000),
    "\xC3", // UTF-8 truncado
];
foreach ($basura as $i => $b) {
    $r = Verifier::verify($b, $politica);
    comprueba('basura #' . $i, !$r->valid && count($r->reasons) > 0);
}
// Y con políticas rotas, que también son entrada de fuera.
$recibo = leerJSON($vectores . '/receipt/valido-1-cosignature.json')['receipt'];
foreach ([[], ['origin' => 'x'], 'no soy json', '{"origin":"x"}', ['origin' => 'x', 'logKey' => 'zz'], 42] as $i => $pol) {
    $r = Verifier::verify($recibo, $pol);
    comprueba('política rota #' . $i, !$r->valid && count($r->reasons) > 0);
}
// Sin signerKey no se verifica un recibo, aunque la política sea válida (ADR-017).
$sinSigner = $politica;
unset($sinSigner['signerKey']);
$r = Verifier::verify($recibo, $sinSigner);
comprueba('sin signerKey no hay veredicto positivo', !$r->valid);

// ---------------------------------------------------------------- contrato --json
require __DIR__ . '/contrato.php';
pruebasDeContrato($vectores);

// ---------------------------------------------------------------- sellador
// El argv primero: no necesita binario de verdad y es donde vivía el hallazgo alto de
// la auditoría del 19-sep (la política que se guardaba y no se pasaba).
require __DIR__ . '/argv.php';
require __DIR__ . '/sellado.php';
pruebasDeArgv();

grupo('sellador: el entorno se comprueba antes de sellar');
$tmp = sys_get_temp_dir();
$passOK = $tmp . '/nucleo-pass-test.txt';
file_put_contents($passOK, "correcta caballo bateria grapa\n");
if (DIRECTORY_SEPARATOR !== '\\') {
    chmod($passOK, 0600);
}
$casos = [
    ['binario que no existe', new Nucleo\Sealer($tmp . '/no-existe-nucleo', $tmp, $passOK), 'no hay ningún fichero en'],
    ['directorio que no existe', new Nucleo\Sealer($tmp . '/no-existe-nucleo', $tmp . '/tampoco', $passOK), 'no hay ningún fichero en'],
];
foreach ($casos as [$nombre, $sealer, $dice]) {
    try {
        $sealer->status();
        comprueba('sellador ' . $nombre, false, 'debería haber lanzado');
    } catch (Nucleo\SealEnvironmentError $e) {
        comprueba('sellador ' . $nombre, str_contains($e->getMessage(), $dice), $e->getMessage());
    }
}
// Y los permisos del fichero de passphrase, donde significan algo. Se rechaza que otros
// la lean o que el grupo la escriba; el grupo con solo lectura —0640 root:www-data— se
// acepta (ADR-029 §D).
if (DIRECTORY_SEPARATOR !== '\\') {
    $passMal = $tmp . '/nucleo-pass-permisos.txt';
    file_put_contents($passMal, "x\n");
    foreach ([0644 => 'legible por otros', 0660 => 'escribible por el grupo', 0604 => 'legible por otros sin grupo'] as $modo => $caso) {
        chmod($passMal, $modo);
        clearstatcache();
        try {
            (new Nucleo\Sealer(PHP_BINARY, $tmp, $passMal))->status();
            comprueba('sellador passphrase ' . $caso, false, 'debería haber lanzado');
        } catch (Nucleo\SealEnvironmentError $e) {
            comprueba('sellador passphrase ' . $caso, str_contains($e->getMessage(), 'lo puede leer o cambiar alguien más'), $e->getMessage());
        } catch (\Throwable $e) {
            comprueba('sellador passphrase ' . $caso, false, 'lanzó otra cosa: ' . $e->getMessage());
        }
    }
    // 0640 y 0600 pasan la comprobación de permisos. Lo que venga después —aquí el
    // «binario» es el propio PHP— puede fallar por otra razón, pero no por esta.
    foreach ([0640, 0600, 0440] as $modo) {
        chmod($passMal, $modo);
        clearstatcache();
        $motivo = '';
        try {
            (new Nucleo\Sealer(PHP_BINARY, $tmp, $passMal))->status();
        } catch (\Throwable $e) {
            $motivo = $e->getMessage();
        }
        comprueba(sprintf('sellador passphrase en %04o se acepta', $modo), !str_contains($motivo, 'fichero de passphrase'), $motivo);
    }
    @unlink($passMal);
}
@unlink($passOK);

// El sellado de punta a punta solo si hay binario: NUCLEO_BIN lo dice. Sin él no se
// silencia nada, se AVISA de que esa parte no se comprobó.
$bin = getenv('NUCLEO_BIN');
if ($bin === false || $bin === '') {
    printf("  ⚠ NUCLEO_BIN no está definida: el sellado de punta a punta NO se comprobó\n");
} else {
    selladoDePuntaAPunta($bin);
}

printf("\n%d comprobaciones, %d fallos\n", $pasan + count($fallos), count($fallos));
if (count($fallos) > 0) {
    print("\nfallos:\n");
    foreach ($fallos as $f) {
        printf("  - %s\n", $f);
    }
    exit(1);
}
print("✔ el SDK de PHP coincide con los vectores compartidos\n");
