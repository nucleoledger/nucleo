# Shared test vectors

Cross-language ground truth. Every implementation (Go core, TS/PHP/Python verifiers)
MUST reproduce these byte-for-byte. Changing anything here requires an ADR.

- jcs/       RFC 8785 vectors (official RFC examples + Nucleo cases), read by both
             internal/jcs and sdk/ts
- merkle/    RFC 6962 roots and proofs (8 canonical leaves, roots n=1..8,
             consistency proofs (1,8), (6,8), (2,5),
             inclusion paths (0,1), (0,8), (5,8), (2,3), (1,5))
             adición autorizada por el dev (auditoría 2fd2745)

             PROCEDENCIA (registrada el 2026-09-26, Sprint 13). Al añadirlos (commits
             8bb4125 y 72bf7bd, 2026-09-04) no se anotó de dónde salían, y el campo
             "source" de los JSON dice «RFC 6962 reference test data», que es impreciso:
             la RFC 6962 no contiene vectores numéricos. El origen de la sesión que los
             escribió no se puede reconstruir. Lo que sí se ha comprobado, valor a valor:

             - Son los datos de prueba del proyecto Certificate Transparency de Google,
               hoy en github.com/transparency-dev/merkle (Apache-2.0, © Google LLC),
               commit fbbcd741c3d1c69d8498487baa8edc9e5824847c:
                 testonly/constants.go      LeafInputs, RootHashes, EmptyRootHash
                   sha256 6faf1957b5727c99593412ca0375f7e1f90ba10d7747dc42624585f948da32a8
                 testonly/reference_test.go TestRefInclusionProof, TestRefConsistencyProof
                   sha256 1891314f4c1e551c532190e4f072a41d103b42c952ea4a9454a9bc75dba5333f
               Las 8 hojas, la raíz vacía, las 8 raíces, los 5 caminos de inclusión y
               las 3 pruebas de consistencia coinciden con esas tablas; ninguno falta
               en ellas ni difiere.
             - Además se recalcularon todos desde la especificación (RFC 9162 §2.1:
               MTH, PATH y SUBPROOF) con Python y hashlib, sin una línea de este
               repositorio: coinciden todos. Una mutación de un solo nibble en
               cualquier fichero la detectan las dos comparaciones.

             sha256 de los ficheros tal como están:
               f23bf514af9ac6e23726bf62f5b32e6d6da97b1fc71fc2c5f5c223e8094fc0e9  consistency.json
               b33e05a58ddcc07d1052849822d4275a286e1d3ed4e2cc6005adebb8a188b6b0  inclusion.json
               b8290a09414ef888ac2ea64e4729a494207798acf9457c2c3566347459cac62d  leaves.json
               18c90345ba9c292d8ea867df151a101ce6fa4d6006fd685277681c05993bc10c  roots.json
- slip39/    45 official SatoshiLabs vectors (15 valid + 30 that MUST be rejected)
             descargados del repositorio canónico de Trezor (python-shamir-mnemonic),
             NO del testdata de la biblioteca que se evalúa; adición autorizada por
             el dev (ADR-010). sha256(vectors.json) =
             13ebecebdd869dd2bc2cdf69e7ce3a158cf106cac76c39d17682b1c6cdabbdc4
- leaf/      vectores de la REGLA DE HOJA leaf/v2 (PROTOCOL.md §2.1): 5 casos de
             leaf_data y leaf_hash, más las 8 raíces de un árbol de 8 hojas.
             Calculados por leaf/generar.py con hashlib y NADA más —ni una línea del
             código Go que verifican—, y el caso de ceros contrastado además con
             sha256sum. El generador se versiona para que cualquiera pueda repetir
             el cálculo sin confiar en nosotros. Adición autorizada por el dev
             (ADR-014, Sprint 7b).

- receipt/   recibos golden generados por receipt/generar.py, un ORÁCULO INDEPENDIENTE
             (Sprint 7f). Implementa leaf/v2, la nota firmada, las cosignatures, el
             header JCS y el recibo entero desde la especificación, con hashlib, json y
             la primitiva Ed25519; no importa una línea de Go. Antes los generaba
             internal/receipt —el paquete que verifican—, y la cuarta auditoría señaló
             que eso falsificaba la regla anti-circularidad del proyecto: un golden que
             sale del código bajo prueba reproduce sus errores.

             Al comparar las dos implementaciones coincidieron BYTE A BYTE en 16 de 17;
             la 17.ª destapó que Go copiaba provable_time a un vector inválido.

                 python3 testdata/vectors/receipt/generar.py          # reescribe
                 python3 testdata/vectors/receipt/generar.py --check  # compara sin escribir

             La suite de Go ya no los escribe: TestVectoresGoldenDicenLaVerdad los lee y
             comprueba que Go se comporta como declaran, y TestMain toma la huella del
             directorio antes y después y falla si algo cambió.

             ENMENDADO el 2026-09-18 (ADR-024). Aquí decía que la ÚNICA excepción era
             valido-firma-mldsa-del-log, que lo generaba Go entero. Ya no: ese vector lo
             construye el oráculo como los demás y solo PRESTA los bytes ML-DSA-44 de
             material/mldsa.json —1312 de clave pública y 2420 de firma—, que ningún
             verificador comprueba. El oráculo recompone hasta el key ID de esa línea
             desde la especificación (el byte 0xff lleva detrás el identificador de
             ADR-007) y exige que la firma prestada sea sobre EXACTAMENTE el cuerpo de
             nota que él produce; si la escena cambia, el material caduca y lo dice.
             Comprobación de que el cambio no movió nada: el vector que salió del oráculo
             es byte a byte el que generaba Go.

             El material se regenera en dos pasos, porque el oráculo tiene que decir
             primero qué hay que firmar:

                 python3 testdata/vectors/receipt/generar.py --mldsa-body
                 NUCLEO_REGENERAR_MATERIAL_MLDSA=1 go test ./internal/receipt \
                     -run TestRegeneraMaterialMLDSA

             (el test ejecuta el primer paso por su cuenta; está escrito para no copiar
             el cuerpo a mano, que es donde se cuela una divergencia).

             ENMENDADO el 2026-10-24 (Sprint 29; ADR-024, enmienda; ADR-034, decisión
             7). Ya no hay material prestado: material/mldsa.json, TestRegeneraMaterialMLDSA
             y --mldsa-body se fueron. Las firmas ML-DSA-44 de las notas las hace OpenSSL
             3.5.9 (mldsa/openssl_mldsa.py) desde la misma semilla, 200..231, y son los
             mismos bytes que firmaba Go: valido-firma-mldsa-del-log no cambió ni uno.
             Desde entonces generar.py necesita ese openssl, y si no está dice la orden
             que lo instala (./scripts/instala-openssl.sh).

             Historia: 3 recibos golden generados por internal/receipt:
             valido-1-cosignature, alterado-encabezado, cosignature-no-confiable.
             Cada fichero lleva el recibo completo, la política de verificación
             (claves en hex), el entry_hash esperado y los dos tiempos. Son LA VARA
             del verificador de TypeScript: si Go y TS no coinciden byte a byte,
             uno de los dos está mal. Se regeneran ejecutando ese test.

             REGENERADOS el 2026-09-10 para leaf/v2 (ADR-014, PROTOCOL 0.2-draft).
             El magic pasó de nucleo.org/receipt@v1 a @v2, la parte de máquina gana
             una línea con la firma del bloque en base64, y el campo entry_hash
             —32 bytes— se sustituye por leaf_data —96: hash ‖ signature— más
             leaf_rule y block_signature. Los recibos de la versión anterior NO
             verifican con el código actual, y eso es deliberado: cambio de ruptura
             pre-1.0 sin consumidores. Los goldens viejos no se conservan; la
             historia de git los tiene si alguien los necesita.

             Y en el mismo sprint, ADR-015: la parte de máquina gana una segunda
             línea con la FIRMA DEL EMISOR sobre el recibo entero, destinatario
             incluido, y la etiqueta del destinatario pasa de "(anotado por el
             emisor, no firmado)" a "(firmado por el emisor)". Se verifica con
             signer_pubkey, que ya viaja en el header: cero claves nuevas que
             repartir.

             Sprint 7d (D.6): valido-n{1,2,4,8,9}-i{0,último} y
             valido-destinatario-imita-firma.

             Sprint 7e (ADR-018, adición autorizada por el dev):
             invalido-cosignature-duplicada — un testigo, su línea DOS veces en la
             nota, recibo re-firmado por el emisor, política 2-de-2. Un testigo
             cuenta una vez (PROTOCOL.md §3.3): los tres verificadores lo rechazan.
             valido-dos-cosignatures-mismo-testigo — el mismo testigo cosigna dos
             veces y la línea TARDÍA va primero; vale la más temprana, que es el
             tiempo demostrable que el vector declara.
             cosignature-no-confiable REGENERADO: su política ya no es "sin
             testigos" —desde ADR-018 esa política no existe—, sino una que acepta a
             un testigo que no cosignó; el rechazo pasa a ser por quórum.
             valido-firma-mldsa-del-log — la nota trae la firma ML-DSA-44 del log
             (ADR-007), como la emite la CLI: los verificadores la ignoran y la
             página la reconoce como del log.

             Sprint 7f (cuarta auditoría, la primera externa; adición autorizada por
             el dev):
             valido-timestamp-con-fraccion — header con fracción de segundo, como los
             que la CLI selló hasta ADR-019; los tres verificadores lo aceptan porque
             el texto lleva el LITERAL del header.
             valido-testigo-proto — el testigo se llama "__proto__": nombre válido de
             signed-note que en JavaScript desaparecía del mapa de testigos.

             Sprint 27 (ADR-017, adición autorizada por el dev el 2026-10-18):
             invalido-bloque-de-clave-ajena — el segundo exploit de la segunda auditoría,
             tal como se ejecutó: los bloques 1-4 re-firmados con una clave ajena
             (semilla 70), autoconsistentes, bajo un checkpoint firmado por la clave real
             del log y cosignado por el testigo real; el recibo del bloque 2 lo firma el
             atacante como emisor. Lo rechazan Go, TS, PHP y el bundle de la página por
             signerKey, y cada uno tiene además un test que comprueba que, con signerKey
             igual a la clave del header, la misma prueba verifica: no cae por otra vía.
             Los 18 vectores anteriores no cambiaron un byte (generar.py --check).

             Sprint 29 (ADR-034 §F, adición autorizada por el dev): seis recibos con una
             política que fija log_mldsa_key, la clave ML-DSA-44 del log, sobre la escena
             de valido-1-cosignature; las líneas ML-DSA las firma OpenSSL y la alterada
             lleva un bit de z cambiado, que OpenSSL confirma que no verifica:
               valido-mldsa-fijada-verificada            la línea buena
               invalido-mldsa-fijada-ausente              ninguna línea ML-DSA
               invalido-mldsa-fijada-alterada             la firma alterada
               invalido-mldsa-fijada-dos-lineas-una-mala  la buena y la alterada
               invalido-mldsa-solo-de-otra-clave          solo una línea de otra clave
               valido-mldsa-fijada-y-linea-de-otra-clave  la buena y una de otra clave
             Llevan "requires": "0.8-draft"; "valid" y "reason" son los de Go, que
             verifica ML-DSA, y "verdicts" declara el de cada uno: go, ts y php (opción
             B de la decisión 5: exigen la línea de la clave y dicen
             "present-unverified", así que la alterada vale en TS y PHP) y
             without_log_mldsa_key, el de una política sin la clave, que es el de todo
             lector 0.7-draft y el que comprueban los tests hasta los Sprints C y D.
             Los 19 vectores anteriores no cambiaron un byte (sha256 antes y después).

             Sprint 32 (Sprint D, adición pedida por el dev): un séptimo recibo de la
             clave fijada, generado igual —generar.py, con la firma de OpenSSL—:
               invalido-mldsa-fijada-mide-2419  la línea lleva el nombre del origin y
                                                el key ID de la clave fijada (f2c2d51c)
                                                y 2419 bytes de firma: la buena sin su
                                                último byte, que OpenSSL rechaza
             Inválido en Go, TS y PHP con el mismo motivo, mldsa_signature_invalid:
             TS y PHP no verifican ML-DSA, pero toda línea de la clave fijada tiene que
             medir 2420 bytes. Con una política sin la clave la línea no tiene la forma
             de ML-DSA-44 y se ignora: válido, "absent". Los 25 recibos anteriores y el
             resto de testdata/vectors/ no cambiaron un byte (sha256 antes y después;
             solo generar.py, que gana el caso).

             Sprint 38 (ADR-035, adición autorizada por el dev): valido-anulacion, el
             recibo del bloque 3, un evento nucleo.void.v1 que anula la factura del bloque
             1 —payload_cid nucleo-void@v1:1; el payload, JCS de dos cadenas, construido a
             mano en generar.py desde PROTOCOL 0.9-draft §5.2—. Es el recibo de un bloque
             cualquiera: verifica en Go, TS, PHP y la página sin cambiar ningún SDK, y por
             eso no lleva "requires". El verificador de Go de v0.4.0-alpha también lo da
             por válido (internal/receipt/testdata/compat-v0.4.0-alpha.json). Los 26
             recibos anteriores y el resto de testdata/vectors/ no cambiaron un byte
             (sha256 antes y después; solo generar.py, que gana el caso).

             Sprint 38b (adición autorizada por el dev): los veinte invalido-b64-*.
             La escena de valido-1-cosignature con un \r, un \n, un espacio o un
             tabulador en mitad del base64 de: el primer nodo de la prueba (nodo-*), la
             firma del bloque (firma-bloque-*), la firma del emisor (firma-recibo-*) y la
             línea de firma del log en la nota (nota-*); y esas cuatro líneas con los
             bits de relleno de su último carácter a uno (*-relleno), que decodifican a
             los mismos bytes: la maleabilidad pura. El emisor re-firma el recibo
             mutado, salvo cuando lo mutado es su propia firma: lo único malo es la
             codificación. Inválidos en Go, TS, PHP y la página con el mismo "reason":
             noncanonical_base64; note_control_character para el \r y el \t de la nota
             (signed-note no admite caracteres de control, y es lo primero que miran
             los tres); receipt_signer_name para el espacio en la firma del emisor (la
             línea se corta por su último espacio y el nombre deja de ser el tenant).
             v0.4.0-alpha los rechaza todos también (compat-v0.4.0-alpha.json). Los 27
             recibos anteriores y el resto de testdata/vectors/ no cambiaron un byte
             (sha256 antes y después; solo generar.py, que gana los casos).

- mldsa/     vectores ML-DSA-44 (FIPS 204) de una implementación INDEPENDIENTE, OpenSSL
             3.5.9 (ADR-034, «Los vectores»; adición autorizada por el dev, Sprint 29).
             firmas.json: (clave pública, mensaje, firma, veredicto) con dos claves
             desde semillas fijas (A = 200..231, la del log de receipt/; B = 100..131),
             firmas deterministas (rnd = 0^32), variante pura; el veredicto es
             ML-DSA.Verify con contexto VACÍO. 5 válidos y 10 negativos: un bit cambiado
             en c̃, en z (dos) y en las pistas (un índice y una cuenta), otra clave, otro
             mensaje, 2419 y 2421 bytes, y una firma con el contexto «nucleo». Cada caso
             dice cómo se firmó y qué mutación lleva. generar.py se niega a escribir un
             caso cuyo veredicto no sea el que da OpenSSL. Sin mensaje vacío: pkeyutl
             -rawin no lo firma.

                 python3 testdata/vectors/mldsa/generar.py --check

             acvp-sigver-mldsa44.json: el subconjunto sigVer del ACVP del NIST
             (usnistgov/ACVP-Server, commit a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324,
             gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json, sha256
             47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437) con el
             filtro de Núcleo: ML-DSA-44, interfaz externa, variante pura, contexto
             vacío. Ese filtro deja UN caso (tcId 10, «modified message», negativo): los
             otros 14 ML-DSA-44 puros del fichero llevan contexto. Lo extrae acvp.py
             --extraer; acvp.py --check, sin red, comprueba el sha256 del subconjunto
             (8e4a9375b883ba5a1d1d86954dc4f0358e6d17b53730ae3a71aed596ff3131c8) y que
             OpenSSL da el veredicto del NIST.

             acvp-sigver-mldsa44-con-contexto.json (Sprint 31): esos otros 14, como
             grupo APARTE, rotulado «con contexto: Núcleo no lo usa» (3 válidos, 11
             negativos: mensaje, compromiso, z y pistas alterados), cada uno verificado
             con su contexto. Mismo commit y mismo fichero de origen; sha256
             2038ddc698711dbc9351bb3643acf948b05edfe27bb4665e1671a903888f26b8, fijado en
             acvp.py, que lo extrae y lo comprueba con OpenSSL junto con el otro. Lo
             juzga en Go TestMLDSAVectoresACVPConContexto, que además exige que un caso
             válido NO verifique con el contexto vacío.

             El cruce: internal/checkpoint.TestMLDSAVectoresOpenSSL comprueba que
             crypto/mldsa deriva las mismas claves, que SignDeterministic (y
             MLDSASigner.Sign) firma BYTE A BYTE lo que firmó OpenSSL y que da cada
             veredicto; TestMLDSAVectoresACVP, que da el del NIST.

- policy/    vectores de la POLÍTICA de verificación (PROTOCOL.md §3.2, ADR-018):
             el texto EXACTO de cada documento y su veredicto. Escritos a mano por
             policy/generar.py leyendo la tabla de PROTOCOL.md —ninguna línea del
             generador usa internal/policy ni sdk/ts/src/policy.ts—, que se versiona
             para que cualquiera repita el cálculo. Los leen el parser de Go, el del
             SDK y el del bundle de la página, y los tres tienen que dar el mismo
             veredicto. Adición autorizada por el dev (Sprint 7e).

             Sprint 28 (PROTOCOL 0.8-draft, ADR-033 y ADR-034, adición autorizada por el
             dev): 58 vectores de los dos miembros nuevos, retiredErasureKeys y
             logMLDSAKey —9 válidos, 49 inválidos, entre ellos el array [{key, until}]
             descartado en la decisión 1—. Llevan "requires": "0.8-draft": un lector
             0.7-draft los rechaza todos como miembro desconocido (§3.2), y hasta los
             Sprints C y D los tests lo comprueban así (los válidos, con ese mensaje).
             Los 76 vectores anteriores no cambiaron un byte (sha256 antes y después).

- erasure/   vectores de la AUTORIZACIÓN DE SUPRESIÓN (PROTOCOL.md §5.1, ADR-032):
             autorizacion.json y casos.json. El texto firmado lo construye
             erasure/generar.py a mano desde §5.1 y la firma Ed25519 la hace la
             biblioteca cryptography de Python; ninguna línea usa internal/erasure.

             Sprint 28 (PROTOCOL 0.8-draft, ADR-033, adición autorizada por el dev):
             autorizacion-segunda-clave.json —la misma autorización con la semilla
             202122…3f, la clave nueva de una rotación— y rotacion.json, 16 cadenas
             dispersas con la política {erasureKey: B, retiredErasureKeys: {A: 41}} (o
             sin erasureKey): las seis filas de la tabla de ADR-033, las dos de la
             decisión 2 y las de la regularización de la decisión 4 —tres que
             regularizan y una por cada condición que falla, más la de un evento que no
             suprime nada anterior—. Los veredictos están escritos a mano en el
             generador; las 25 firmas se comprobaron además con OpenSSL 3.0.2
             (pkeyutl -verify -rawin), cada una con la clave que dice y ninguna con las
             otras dos. autorizacion.json y casos.json no cambiaron un byte.

- void/      vectores del EVENTO DE ANULACIÓN (PROTOCOL 0.9-draft §5.2, ADR-035; adición
             autorizada por el dev, Sprint 37, 2026-11-23). Llevan "requires": "0.9-draft" y
             ningún código los lee todavía: la implementación es el Sprint 38.

             payload.json   el payload, JCS de dos cadenas: 4 válidos (el de la decisión 3,
                            <i> = 3, 109 bytes, 33e90e55…; <i> = 0; <i> = 2^53 − 1; otro
                            <h>) con bytes, longitud y SHA-256, y 6 que no lo son (índice
                            como número, con cero a la izquierda, 2^53, hash en mayúsculas,
                            un miembro de más, otro orden), con su motivo y el SHA-256 de
                            sus bytes.
             cid.json       el payload_cid (R1): 3 válidos y 7 inválidos.
             reconcile.json 23 escenarios: cadenas completas desde el génesis, cada bloque
                            entero (header, hash y firma), y el sistema vivo; el veredicto
                            esperado es voided, erased, findings (estado, índice, regla y
                            motivo) y el código de salida.

             Los calcula void/generar.py, sin una línea de Núcleo: el payload y los headers
             con json y hashlib desde §5.2 y §1, las firmas con cryptography (el tenant con
             la semilla C de erasure/, 404142…5f; las autorizaciones de supresión con la A,
             000102…1f). Los SHA-256 de los payloads válidos se contrastan con sha256sum, y
             el generador se niega a escribir si el de la decisión 3 no es el que publicó la
             ADR. Los veredictos están escritos a mano en el generador, escenario por
             escenario; él solo rellena de la cadena el sealed_hash y los tiempos de voided.
             Comprobado además, sin entrar en el repositorio: las 112 firmas de bloque y las 3
             autorizaciones verifican con OpenSSL 3.5.9 (pkeyutl -verify -rawin) con su clave
             y no con la otra, y las 23 cadenas pasan ledger.VerifyChain.

                 python3 testdata/vectors/void/generar.py --check

             Diferencias con el plan de ADR-035:
             - «R3: <i> apunta a un bloque que no existe» no está: en una cadena completa
               todo índice menor que el del evento existe, así que R2 ya lo cubre. A cambio,
               R3 tiene dos casos: el hash de otro bloque, y un voided_index en el payload
               distinto del del payload_cid.
             - «el evento de anulación no está en el sistema vivo» no es un escenario
               aparte: ninguno lo tiene, y en ninguno es faltante (valida-factura-presente
               lo dice).
             - Cuando fallan varias reglas, se informa la primera en el orden R1…R6; cada
               escenario inválido rompe una sola.

             sha256 de los ficheros tal como están:
               8c8494a962f45cac5e4fd0c39af004fb0312fc12bfed56d6703c69a65249cc3e  cid.json
               e7234be1f481b387bfb01d304bd5feff141c40997f4f4dc9403b34cf595179d2  payload.json
               4c74bd42b8e2f783baf7fd156f0e6f945b290c97d603bdb9d52d3ee0f3a33a5d  reconcile.json
             Ningún otro fichero de testdata/vectors/ cambió un byte (sha256 antes y después),
             salvo este README; cli-json/ tampoco: ninguno de sus vectores es de reconcile.

- policy-fingerprint/
             vectores de la HUELLA DE LA POLÍTICA (PROTOCOL 0.10-draft §3.4, ADR-036;
             adición autorizada por el dev, Sprint 46, 2026-12-02). Llevan
             "requires": "0.10-draft" y ningún código los lee todavía: la implementación es
             el Sprint 47.

             fingerprint.json   47 casos, cada uno con text (la política tal cual), valid,
                                jcs (los bytes que se resumen tras la etiqueta) y
                                fingerprint (64 hex; null si la política es inválida):
                                - politica: las 22 válidas de policy/, con su texto copiado
                                  y policy_vector; valida-minima da 9c2dbd81…, la huella que
                                  publicó ADR-036 (el generador se niega a escribir si no);
                                - invariancia (12): otros bytes, misma huella (same_as): las
                                  seis de valida-minima, retirada-una/-sangrada, \u0061 por
                                  «a», \/ por /, un nombre entero en escapes, y dos testigos
                                  U+1F600 y U+FF61, cuyo orden por unidades UTF-16 no es el
                                  de punto de código —en la JCS va primero U+1F600—, con
                                  fingerprint_if_sorted_by_code_point, la huella que daría
                                  una JCS que ordena mal;
                                - cambio (7): un miembro cambiado, otra huella
                                  (differs_from): quorum, nombre de testigo, un testigo más
                                  —que resulta ser valida-dos-testigos-quorum-1 escrita a
                                  mano—, signerKey, erasureKey, un corte +1, una cifra de
                                  logMLDSAKey;
                                - sin-huella (6): inválidas de policy/ —repetido tras
                                  escape, surrogate suelto, retiredErasureKeys vacío,
                                  miembro desconocido, variante en mayúsculas, quorum mayor
                                  que los testigos—, con su reason; varias tienen una JCS,
                                  y por eso §3.4 valida antes de calcular.
                                Y domain_separation: para valida-minima, la huella, el
                                sha256 del fichero (b67a22e8…) y el de la JCS sin etiqueta
                                (df5111fb…), tres valores distintos.
             normalizacion.json 25 huellas tecleadas: quitar los separadores U+0020, U+0009,
                                U+000A, U+000D, U+00A0 y U+202F —ninguno más; enmienda del
                                2026-12-02, Sprint 47—, A–F a minúsculas y exactamente 64
                                [0-9a-f]. Válidas: seguida, agrupada 8×8, en mayúsculas,
                                mezcladas, con espacios dobles, con tabulador, cortada con
                                LF y con CRLF, con U+00A0, con U+202F y con los seis a la
                                vez; 64 ceros es válida y NO coincide. Error de uso: 63 y
                                65 cifras, una «g», vacía, solo espacios, 0x delante,
                                guiones, el prefijo de 16, una cifra de ancho completo, y
                                tres blancos fuera del conjunto (U+2003, U+000B, U+3000).
                                matches_valida_minima, en las válidas. Los blancos se
                                escriben en generar.py con chr(), no literales.

             Los calcula policy-fingerprint/generar.py sin una línea de Núcleo: la JCS es la
             del script de la decisión 2 de ADR-036 y el SHA-256 el de hashlib, contrastado
             con sha256sum en cada valor. Qué políticas son válidas lo dicen los vectores de
             policy/ (las copiadas) o está escrito a mano en el generador (las nuevas); las
             relaciones same_as y differs_from también, y el generador comprueba que los
             hashes las cumplen y que dos políticas no declaradas iguales no dan la misma
             huella. Comprobado además, sin entrar en el repositorio: las 41 JCS son las de
             internal/jcs byte a byte, y las 47 políticas tienen en internal/policy el
             veredicto que dice valid.

                 python3 testdata/vectors/policy-fingerprint/generar.py --check

             sha256 de los ficheros tal como están (tras la enmienda del Sprint 47):
               c5a3785089ae48664c7c75ac9894c885ed74b3c6ca75797bd2d28740cb159434  fingerprint.json
               4b6462bd496ee596377c670d70b328ca0d0c47417f910570735d2b96e915cf77  normalizacion.json
               e63f937c1c07570a4c0941e8cd9ad2375f8383458b441d52f7a0f3af33ce92ae  generar.py
             Ningún otro fichero de testdata/vectors/ cambió un byte (sha256 antes y después),
             salvo este README.
