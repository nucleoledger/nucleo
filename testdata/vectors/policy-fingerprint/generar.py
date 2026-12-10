#!/usr/bin/env python3
# Genera los vectores de la HUELLA DE LA POLÍTICA (PROTOCOL 0.10-draft §3.4, ADR-036):
# fingerprint.json y normalizacion.json.
#
# Implementación independiente: la JCS es la del script de la decisión 2 de ADR-036 —ordena
# los miembros por unidades de código UTF-16, como pide RFC 8785, y escribe las cadenas con
# json.dumps(ensure_ascii=False)—, y el SHA-256 es el de hashlib, contrastado en cada vector
# con `sha256sum`. Ninguna línea usa el código de Núcleo (internal/jcs, internal/policy,
# sdk/ts, sdk/php).
#
# Lo que este script NO decide: si una política es válida. Eso lo dicen los vectores de
# testdata/vectors/policy/ (su campo "valid", escrito a mano allí) para las que se copian de
# allí, y está escrito a mano aquí, caso por caso, para las nuevas, cada una construida con
# las reglas de §3.2 a la vista. Tampoco decide qué casos deben coincidir: las relaciones
# "same_as" y "differs_from" están escritas a mano, y el script solo comprueba que los hashes
# las cumplen.
#
#   python3 testdata/vectors/policy-fingerprint/generar.py          # reescribe
#   python3 testdata/vectors/policy-fingerprint/generar.py --check  # compara sin escribir
import hashlib, json, os, shutil, subprocess, sys

AQUI = os.path.dirname(os.path.abspath(__file__))
POLITICAS = os.path.join(AQUI, "..", "policy")
REQUIRES = "0.10-draft"
ETIQUETA = b"nucleoledger.com/policy-fingerprint@v1\n"
assert len(ETIQUETA) == 39 and ETIQUETA.endswith(b"\n")  # 38 de la etiqueta y el salto

# La huella de valida-minima que publicó ADR-036 (decisión 2) antes de que existiera este
# generador. Si este script diera otra, el script estaría mal, no la ADR.
HUELLA_ADR = "9c2dbd815a5c2a1aefbd5d22db3f81c9282e7d0dde32c90c664ea4b2c5a4463a"

K1 = "5e423033044f56a13a686799487bcbfa63dd1e39204cec27dd39a26daa615628"  # logKey
K3 = "dd7e84d010aed28a416e928f50c4c09ac0f94a8f5b346548168bddb61cdb7263"  # testigo w1
K4 = "9ad2d5b3d3cc90105737568e1b5850035c181004e46f967da9ba21188818f004"  # testigo w2
O = "nucleoledger.com/mi-empresa"
W1 = "witness.nucleoledger.com/w1"


# --- la JCS de la decisión 2 de ADR-036, la misma función ------------------------------------

def sin_repetidos(pares):
    d = dict(pares)
    if len(d) != len(pares):
        raise ValueError("miembro repetido")
    return d


def jcs_valor(v):
    if isinstance(v, dict):
        claves = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(jcs_valor(k) + ":" + jcs_valor(v[k]) for k in claves) + "}"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValueError("valor que una política válida no tiene")
    return str(v)


def jcs(texto):
    v = json.loads(texto, object_pairs_hook=sin_repetidos)
    return jcs_valor(v).encode("utf-8")  # un surrogate suelto hace fallar el encode


def jcs_por_punto_de_codigo(texto):
    # La JCS EQUIVOCADA: ordena como Python por defecto. Solo para el vector de la trampa.
    def f(v):
        if isinstance(v, dict):
            return "{" + ",".join(f(k) + ":" + f(v[k]) for k in sorted(v)) + "}"
        return jcs_valor(v)
    return f(json.loads(texto, object_pairs_hook=sin_repetidos)).encode("utf-8")


def sha(b):
    h = hashlib.sha256(b).hexdigest()
    if shutil.which("sha256sum") is None:
        sys.exit("generar.py: hace falta sha256sum (coreutils) para la segunda opinión")
    out = subprocess.run(["sha256sum"], input=b, capture_output=True, check=True).stdout
    if out.split()[0].decode() != h:
        sys.exit("generar.py: hashlib y sha256sum no coinciden")
    return h


def huella(texto):
    return sha(ETIQUETA + jcs(texto))


def politica(nombre):
    with open(os.path.join(POLITICAS, nombre + ".json"), encoding="utf-8") as f:
        return json.load(f)


# --- fingerprint.json --------------------------------------------------------------------------

CASOS = []


def caso(nombre, grupo, texto, descripcion, valida=True, same_as=None, differs_from=None,
         desde=None, motivo=""):
    CASOS.append({"name": nombre, "group": grupo, "description": descripcion, "text": texto,
                  "valid": valida, "policy_vector": desde, "reason": motivo,
                  "same_as": same_as, "differs_from": differs_from})


# 1. Una por cada política válida de testdata/vectors/policy/, con su texto tal cual. Las
#    relaciones entre ellas (las seis de valida-minima, retirada-una/retirada-sangrada) se
#    escriben en el grupo 2.
VALIDAS = sorted(f[:-5] for f in os.listdir(POLITICAS)
                 if f.startswith("valida-") and f.endswith(".json"))
for n in VALIDAS:
    p = politica(n)
    assert p["valid"] is True, n
    caso("politica-" + n, "politica", p["text"],
         "La huella de la política válida %s de testdata/vectors/policy/: %s"
         % (n, p["description"]), desde=n)

# 2. Invariancia: otros bytes, la misma política, la misma huella.
for n in ["valida-otro-orden", "valida-sangrada", "valida-escape-barra",
          "valida-nombre-con-escape", "valida-justo-65536"]:
    caso("invariancia-" + n, "invariancia", politica(n)["text"],
         "%s y valida-minima son la misma política escrita con otros bytes: la misma huella."
         % n, same_as="politica-valida-minima", desde=n)
caso("invariancia-valida-retirada-sangrada", "invariancia",
     politica("valida-retirada-sangrada")["text"],
     "valida-retirada-sangrada y valida-retirada-una, la misma política con otra sangría.",
     same_as="politica-valida-retirada-una", desde="valida-retirada-sangrada")

MINIMA = politica("valida-minima")["text"]
assert MINIMA == ('{"origin":"%s","logKey":"%s","witnesses":{"%s":"%s"},"quorum":1}'
                  % (O, K1, W1, K3))
caso("invariancia-origin-escape-u0061", "invariancia",
     MINIMA.replace('mi-empresa"', 'mi-empres\\u0061"'),
     "El origin de valida-minima con \\u0061 en lugar de su última «a»: la JCS escribe la "
     "letra, y la huella es la de valida-minima.", same_as="politica-valida-minima")
caso("invariancia-origin-escape-barra", "invariancia",
     MINIMA.replace('"nucleoledger.com/mi-empresa"', '"nucleoledger.com\\/mi-empresa"'),
     "El origin de valida-minima con \\/ en lugar de /: la JCS no escapa la barra.",
     same_as="politica-valida-minima")
caso("invariancia-todo-escapado", "invariancia",
     MINIMA.replace('"quorum"', '"\\u0071\\u0075\\u006f\\u0072\\u0075\\u006d"'),
     "El nombre del miembro quorum entero en escapes \\u: es el mismo miembro.",
     same_as="politica-valida-minima")

# Dos testigos cuyo orden por unidades UTF-16 no es el orden por punto de código: U+1F600
# (en UTF-16, \ud83d\ude00) va ANTES que U+FF61 (\uff61), aunque como punto de código va
# después. El de referencia los escribe en UTF-8 literal; los otros, con escapes y en el
# otro orden.
UTF16_REF = ('{"origin":"%s","logKey":"%s","witnesses":{"\uff61":"%s","\U0001F600":"%s"},'
             '"quorum":1}' % (O, K1, K3, K4))
caso("utf16-orden-referencia", "invariancia", UTF16_REF,
     "Dos testigos, «\uff61» (U+FF61) y «\U0001F600» (U+1F600), en UTF-8 literal. En la JCS "
     "va primero U+1F600: RFC 8785 ordena por unidades de código UTF-16 (0xD83D < 0xFF61), "
     "no por punto de código. Ver fingerprint_if_sorted_by_code_point.")
caso("utf16-orden-escapado", "invariancia",
     '{"quorum":1,"witnesses":{"\\ud83d\\ude00":"%s","\\uff61":"%s"},"logKey":"%s",'
     '"origin":"%s"}' % (K4, K3, K1, O),
     "La misma política, con los dos nombres en escapes \\u (el par de surrogates de U+1F600) "
     "y los miembros en otro orden: la misma huella.", same_as="utf16-orden-referencia")
caso("utf16-orden-mixto", "invariancia",
     '{"origin":"%s","logKey":"%s","witnesses":{"\U0001F600":"%s","\\uff61":"%s"},'
     '"quorum":1}' % (O, K1, K4, K3),
     "La misma, con U+1F600 literal y U+FF61 escapado.", same_as="utf16-orden-referencia")

# 2b. Los escapes de la JCS (Sprint 49; H1 de la revisión B del 2026-12-09: ningún caso
#     llevaba un carácter que la JCS escape, y tres mutantes de jcsCadena de PHP pasaban los
#     vectores). origin y los nombres de testigo admiten cualquier cadena no vacía, así que
#     estos caracteres pueden aparecer en una política de verdad. RFC 8785 §3.2.2.2: " y \\
#     con barra; \b \f \n \r \t en su forma corta; el resto de U+0000–U+001F como \u00xx en
#     minúsculas; DEL, U+2028, U+2029 y U+FEFF, literales. Todo con chr(): el fuente no lleva
#     invisibles.
DEL, LS, PS, ZWNBSP = chr(0x7F), chr(0x2028), chr(0x2029), chr(0xFEFF)
CTRL_CORTOS = chr(0x08) + chr(0x0C) + chr(0x0A) + chr(0x0D) + chr(0x09)
CTRL_LARGOS = chr(0x01) + chr(0x1F)
ORIGIN_ESC = "nucleoledger.com/" + '"' + chr(0x5C) + CTRL_CORTOS + CTRL_LARGOS + DEL + LS + PS + "x" + ZWNBSP + "y"
K5 = "a1" * 32
K6 = "b2" * 32
TESTIGOS_ESC = [('w"' + chr(0x5C) + "1", K3), ("w" + CTRL_CORTOS + "2", K4),
                ("w" + CTRL_LARGOS + "3", K5), ("w" + DEL + LS + PS + "4" + ZWNBSP + "z", K6)]


def politica_esc(origin, testigos, ascii):
    return json.dumps({"origin": origin, "logKey": K1, "witnesses": dict(testigos), "quorum": 1},
                      ensure_ascii=ascii, separators=(",", ":"))


# La JCS esperada de los escapes, escrita a mano (no con json.dumps): la segunda opinión.
B = chr(0x5C)
JCS_ORIGIN_ESC = ('"nucleoledger.com/' + B + '"' + B + B + B + "b" + B + "f" + B + "n" + B + "r" + B + "t"
                  + B + "u0001" + B + "u001f" + DEL + LS + PS + "x" + ZWNBSP + 'y"')
assert jcs_valor(ORIGIN_ESC) == JCS_ORIGIN_ESC, "json.dumps no escapa como RFC 8785"

caso("escapes-origin", "escapes", politica_esc(ORIGIN_ESC, [(W1, K3)], False),
     "valida-minima con un origin que lleva comilla, barra invertida, BS, FF, LF, CR, TAB, "
     "U+0001, U+001F, DEL, U+2028, U+2029 y U+FEFF en medio: la JCS escapa los siete primeros "
     "(los cinco controles con su escape corto) y U+0001 y U+001F como u0001 y u001f, en "
     "minúsculas, y deja los demás literales. El texto los trae en su forma JSON mínima.",
     differs_from="politica-valida-minima")
caso("escapes-origin-todo-en-u", "escapes", politica_esc(ORIGIN_ESC, [(W1, K3)], True),
     "La misma política con todo lo que no es ASCII imprimible escrito como escape u de JSON: "
     "la misma huella.", same_as="escapes-origin")
caso("escapes-testigos", "escapes", politica_esc(O, TESTIGOS_ESC, False),
     "Cuatro testigos cuyos nombres llevan los mismos caracteres que escapes-origin; quorum 1.",
     differs_from="politica-valida-minima")
caso("escapes-testigos-todo-en-u", "escapes", politica_esc(O, TESTIGOS_ESC, True),
     "La misma, con los nombres escritos con escapes u de JSON: la misma huella.",
     same_as="escapes-testigos")

# 3. Un miembro cambiado, otra huella.
caso("cambio-quorum", "cambio", politica("valida-dos-testigos-quorum-2")["text"],
     "valida-dos-testigos-quorum-1 con quorum 2: otra huella.",
     differs_from="politica-valida-dos-testigos-quorum-1", desde="valida-dos-testigos-quorum-2")
caso("cambio-nombre-de-testigo", "cambio",
     MINIMA.replace("witness.nucleoledger.com/w1", "witness.nucleoledger.com/w9"),
     "valida-minima con el testigo llamado w9 en vez de w1, con la misma clave: otra huella.",
     differs_from="politica-valida-minima")
caso("cambio-un-testigo-mas", "cambio",
     MINIMA.replace('"%s":"%s"}' % (W1, K3),
                    '"%s":"%s","witness.nucleoledger.com/w2":"%s"}' % (W1, K3, K4)),
     "valida-minima con un segundo testigo (w2), quorum 1: otra huella. Construida a mano, es "
     "la misma política que valida-dos-testigos-quorum-1, escrita de otra forma: su huella.",
     differs_from="politica-valida-minima", same_as="politica-valida-dos-testigos-quorum-1")
caso("cambio-signerkey-presente", "cambio", politica("valida-con-signerkey")["text"],
     "valida-minima con signerKey: ausente y presente son dos políticas, dos huellas.",
     differs_from="politica-valida-minima", desde="valida-con-signerkey")
caso("cambio-erasurekey-anadida", "cambio", politica("valida-con-erasurekey")["text"],
     "valida-con-signerkey con erasureKey: otra huella.",
     differs_from="politica-valida-con-signerkey", desde="valida-con-erasurekey")
RET = politica("valida-retirada-una")["text"]
assert RET.count(":41}") == 1
caso("cambio-corte-mas-uno", "cambio", RET.replace(":41}", ":42}"),
     "valida-retirada-una con el corte de la clave retirada en 42 en vez de 41: otra huella.",
     differs_from="politica-valida-retirada-una")
MLDSA = politica("valida-con-logmldsakey")["text"]
i = MLDSA.index('"logMLDSAKey":"') + len('"logMLDSAKey":"')
assert MLDSA[i] == "0"
caso("cambio-una-cifra-de-logmldsakey", "cambio", MLDSA[:i] + "1" + MLDSA[i + 1:],
     "valida-con-logmldsakey con la primera cifra de logMLDSAKey cambiada de 0 a 1: otra "
     "huella.", differs_from="politica-valida-con-logmldsakey")

# 5. Sin huella: políticas inválidas, con el motivo de su vector. Varias tienen una JCS
#    (una política con un miembro desconocido o con retiredErasureKeys vacío se serializa sin
#    problema): por eso §3.4 exige validar ANTES de calcular.
for n in ["invalida-duplicado-por-escape", "invalida-surrogate-suelto",
          "invalida-retiradas-vacio", "invalida-miembro-desconocido",
          "invalida-variante-mayusculas-sola", "invalida-quorum-mayor-que-testigos"]:
    p = politica(n)
    assert p["valid"] is False, n
    caso("sin-huella-" + n, "sin-huella", p["text"],
         "Inválida en testdata/vectors/policy/ (%s): no tiene huella; el verificador da el "
         "error de la política, no un valor." % p["description"],
         valida=False, desde=n, motivo=p["reason"])


def construye():
    salida = []
    por_nombre = {}
    for c in CASOS:
        x = {"name": c["name"], "group": c["group"], "description": c["description"],
             "text": c["text"], "valid": c["valid"]}
        if c["policy_vector"]:
            x["policy_vector"] = c["policy_vector"]
        if c["valid"]:
            j = jcs(c["text"])
            x["jcs"] = j.decode("utf-8")
            x["fingerprint"] = huella(c["text"])
        else:
            x["reason"] = c["reason"]
            x["fingerprint"] = None
        for rel in ("same_as", "differs_from"):
            if c[rel]:
                x[rel] = c[rel]
        salida.append(x)
        por_nombre[x["name"]] = x

    # Las relaciones escritas a mano, comprobadas.
    for x in salida:
        if "same_as" in x and x["fingerprint"] != por_nombre[x["same_as"]]["fingerprint"]:
            sys.exit("generar.py: %s debía tener la huella de %s" % (x["name"], x["same_as"]))
        if "differs_from" in x and x["fingerprint"] == por_nombre[x["differs_from"]]["fingerprint"]:
            sys.exit("generar.py: %s no debía tener la huella de %s" % (x["name"], x["differs_from"]))
    # Ninguna huella se repite fuera de lo declarado. Las clases de equivalencia salen de las
    # relaciones same_as y de que dos casos copien el mismo vector de política; dos clases
    # distintas tienen que dar huellas distintas.
    padre = {x["name"]: x["name"] for x in salida}

    def raiz(n):
        while padre[n] != n:
            n = padre[n]
        return n

    def une(a, b):
        padre[raiz(a)] = raiz(b)

    por_vector = {}
    for x in salida:
        if "same_as" in x:
            une(x["name"], x["same_as"])
        if x.get("policy_vector"):
            if x["policy_vector"] in por_vector:
                une(x["name"], por_vector[x["policy_vector"]])
            por_vector.setdefault(x["policy_vector"], x["name"])
    huella_de_clase = {}
    for x in salida:
        if x["fingerprint"] is None:
            continue
        r = raiz(x["name"])
        if huella_de_clase.setdefault(r, x["fingerprint"]) != x["fingerprint"]:
            sys.exit("generar.py: %s no tiene la huella de su clase" % x["name"])
    if len(set(huella_de_clase.values())) != len(huella_de_clase):
        sys.exit("generar.py: dos políticas no declaradas iguales tienen la misma huella")

    m = por_nombre["politica-valida-minima"]
    if m["fingerprint"] != HUELLA_ADR:
        sys.exit("generar.py: la huella de valida-minima no es la que publicó ADR-036")

    # 4. La separación de dominio, en valida-minima.
    sep = {
        "name": "separacion-de-dominio",
        "description": "Para valida-minima: la huella, el SHA-256 de los bytes del fichero y el "
                       "SHA-256 de la JCS sin la etiqueta son tres valores distintos. Un "
                       "verificador que dé cualquiera de los dos últimos como huella está mal.",
        "policy": "politica-valida-minima",
        "fingerprint": m["fingerprint"],
        "file_sha256": sha(m["text"].encode("utf-8")),
        "jcs_sha256": sha(m["jcs"].encode("utf-8")),
        "label": ETIQUETA.decode("ascii"),
    }
    if len({sep["fingerprint"], sep["file_sha256"], sep["jcs_sha256"]}) != 3:
        sys.exit("generar.py: la separación de dominio no separa")

    # La trampa del orden: lo que daría una JCS que ordena por punto de código.
    r = por_nombre["utf16-orden-referencia"]
    trampa = sha(ETIQUETA + jcs_por_punto_de_codigo(r["text"]))
    if trampa == r["fingerprint"]:
        sys.exit("generar.py: el vector del orden UTF-16 no distingue los dos órdenes")
    r["fingerprint_if_sorted_by_code_point"] = trampa

    return {
        "description": "Huella de la política (PROTOCOL 0.10-draft §3.4, ADR-036): "
                       "SHA-256(\"nucleoledger.com/policy-fingerprint@v1\\n\" || JCS(política)), "
                       "en 64 cifras hex minúsculas. jcs son los bytes UTF-8 que se resumen tras "
                       "la etiqueta. Una política inválida no tiene huella (fingerprint: null). "
                       "Calculado con la JCS independiente de generar.py y hashlib, contrastado "
                       "con sha256sum.",
        "requires": REQUIRES,
        "cases": salida,
        "domain_separation": sep,
    }


# --- normalizacion.json ------------------------------------------------------------------------
# Lo que alguien teclea como huella esperada (§3.4, «Comparing a typed fingerprint»): quitar
# los SEPARADORES —exactamente U+0020, U+0009, U+000A, U+000D, U+00A0 y U+202F, y ningún otro
# carácter (enmienda del 2026-12-02, Sprint 47: copiar de un anexo en PDF trae saltos de línea
# y espacios no separables)—, pasar A–F a minúsculas, y exigir exactamente 64 [0-9a-f]. Lo
# demás es un error de uso, nunca un «no coincide». El conjunto es explícito porque «espacio en
# blanco» no significa lo mismo en Go, JavaScript y PHP. Esperado escrito a mano en cada caso.
# Los caracteres se escriben con chr() para que el fuente no lleve blancos invisibles.

SEPARADORES = (chr(0x20), chr(0x09), chr(0x0A), chr(0x0D), chr(0xA0), chr(0x202F))
TAB, LF, CR, NBSP, NNBSP = chr(0x09), chr(0x0A), chr(0x0D), chr(0xA0), chr(0x202F)

H = HUELLA_ADR
G = " ".join(H[k:k + 8] for k in range(0, 64, 8))
OTRA = "0" * 64


def entrada(nombre, texto, descripcion, normalizado=None):
    return {"name": nombre, "input": texto, "description": descripcion,
            "valid": normalizado is not None, "normalized": normalizado}


NORMALIZACION = [
    entrada("seguida-minusculas", H, "La forma de las máquinas: tal cual.", H),
    entrada("agrupada-8x8", G, "La forma para personas, ocho grupos de ocho: válida.", H),
    entrada("mayusculas", H.upper(), "En mayúsculas: el mismo valor.", H),
    entrada("agrupada-mayusculas", G.upper(), "Agrupada y en mayúsculas.", H),
    entrada("mezcla-mayusculas", H[:32].upper() + H[32:], "Mitad en mayúsculas.", H),
    entrada("espacios-alrededor-y-dobles", "  " + G.replace(" ", "  ") + " ",
            "Espacios delante, detrás y dobles entre grupos: se quitan todos.", H),
    entrada("otra-huella-bien-formada", OTRA,
            "64 ceros: bien formada, así que no es un error de uso; comparada con la de "
            "valida-minima, NO coincide (policy_fingerprint_mismatch).", OTRA),
    entrada("63-cifras", H[:63], "Una cifra de menos: error de uso."),
    entrada("65-cifras", H + "0", "Una cifra de más: error de uso."),
    entrada("caracter-no-hex", H[:63] + "g", "Una «g»: error de uso."),
    entrada("vacia", "", "Vacía: error de uso."),
    entrada("solo-espacios", "        ", "Solo espacios: tras quitarlos queda vacía."),
    entrada("prefijo-0x", "0x" + H, "Con 0x delante: no son 64 cifras hex."),
    entrada("tabulador", H[:32] + TAB + H[32:],
            "Un tabulador (U+0009) entre las mitades: es un separador, se quita.", H),
    entrada("salto-de-linea-lf", G[:35] + LF + G[36:],
            "La huella agrupada cortada en dos líneas con LF (U+000A), como al copiar de un PDF.",
            H),
    entrada("salto-de-linea-crlf", G[:35] + CR + LF + G[36:],
            "La misma, cortada con CRLF (U+000D U+000A).", H),
    entrada("espacio-no-separable", G.replace(" ", NBSP),
            "Agrupada con espacios no separables (U+00A0), como los pone Word.", H),
    entrada("espacio-no-separable-estrecho", G.replace(" ", NNBSP),
            "Agrupada con espacios no separables estrechos (U+202F).", H),
    entrada("todos-los-separadores", " " + TAB + H[:16] + LF + H[16:32] + CR + LF + H[32:48]
            + NBSP + H[48:] + NNBSP,
            "Los seis separadores a la vez, delante, entre y detrás: se quitan todos.", H),
    entrada("espacio-em", G.replace(" ", chr(0x2003)),
            "Agrupada con U+2003 (em space): no está en el conjunto, error de uso."),
    entrada("tabulador-vertical", H[:32] + chr(0x0B) + H[32:],
            "Un tabulador vertical (U+000B): blanco para algunas bibliotecas, no separador aquí."),
    entrada("espacio-ideografico", H[:32] + chr(0x3000) + H[32:],
            "Un espacio ideográfico (U+3000): fuera del conjunto, error de uso."),
    entrada("guiones", "-".join(H[k:k + 8] for k in range(0, 64, 8)),
            "Agrupada con guiones en vez de espacios: error de uso."),
    entrada("prefijo-de-16", H[:16],
            "Solo los 16 primeros: un prefijo no sustituye a la huella (§3.4)."),
    entrada("cifras-de-ancho-completo", "\uff19" + H[1:],
            "La primera cifra en ancho completo (U+FF19): no es [0-9a-f]."),
]

# La huella de la etiqueta sola (Sprint 49; H3 de la revisión B del 2026-12-09): el SHA-256 de
# los 39 bytes de la etiqueta, sin política. Es lo que da la receta con una JCS que falló sin
# que nadie lo viera —con cualquier política inválida— y nunca la huella de una política (haría
# falta una colisión de SHA-256): una huella esperada con ese valor es un error de uso, con un
# mensaje que lo dice. Calculada aquí con hashlib y sha256sum.
ETIQUETA_SOLA = sha(ETIQUETA)
assert ETIQUETA_SOLA.startswith("f05812c5")
NORMALIZACION += [
    entrada("etiqueta-sola", ETIQUETA_SOLA,
            "SHA-256 de la etiqueta sola, sin JCS: lo que da la receta cuando el cálculo de la JCS "
            "falló. Bien formada, pero nunca es la huella de una política: error de uso."),
    entrada("etiqueta-sola-agrupada-mayusculas",
            " ".join(ETIQUETA_SOLA[k:k + 8] for k in range(0, 64, 8)).upper(),
            "La misma, agrupada y en mayúsculas: se rechaza después de normalizar."),
]


def construye_normalizacion():
    for e in NORMALIZACION:
        # Comprobación del esperado escrito a mano con la regla de §3.4.
        n = "".join(ch for ch in e["input"] if ch not in SEPARADORES)
        n = "".join(ch.lower() if ch in "ABCDEF" else ch for ch in n)
        ok = len(n) == 64 and all(ch in "0123456789abcdef" for ch in n) and n != ETIQUETA_SOLA
        if ok != e["valid"] or (ok and n != e["normalized"]):
            sys.exit("generar.py: el esperado de %s no es el de la regla" % e["name"])
        if e["valid"]:
            e["matches_valida_minima"] = e["normalized"] == H
    return {
        "description": "Normalización de una huella tecleada (PROTOCOL 0.10-draft §3.4, enmienda "
                       "del 2026-12-02): quitar los separadores U+0020, U+0009, U+000A, U+000D, "
                       "U+00A0 y U+202F —ninguno más—, A–F a minúsculas, y exactamente 64 "
                       "[0-9a-f]. "
                       "valid: false es un error de uso, no un «no coincide». "
                       "matches_valida_minima compara con la huella de valida-minima.",
        "requires": REQUIRES,
        "against": H,
        "separators": ["U+0020", "U+0009", "U+000A", "U+000D", "U+00A0", "U+202F"],
        "rejected_label_only": ETIQUETA_SOLA,
        "cases": NORMALIZACION,
    }


def texto_json(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


def main():
    check = "--check" in sys.argv[1:]
    ficheros = {"fingerprint.json": construye(), "normalizacion.json": construye_normalizacion()}
    mal = []
    for nombre, obj in ficheros.items():
        ruta = os.path.join(AQUI, nombre)
        nuevo = texto_json(obj)
        if check:
            try:
                with open(ruta, encoding="utf-8") as f:
                    if f.read() != nuevo:
                        mal.append(nombre)
            except FileNotFoundError:
                mal.append(nombre)
        else:
            with open(ruta, "w", encoding="utf-8", newline="\n") as f:
                f.write(nuevo)
    if mal:
        sys.exit("generar.py --check: no coinciden con lo que calcula el generador: " + ", ".join(mal))
    n = len(ficheros["fingerprint.json"]["cases"])
    print("policy-fingerprint: %d casos de huella y %d de normalización%s" % (
        n, len(NORMALIZACION), " (coinciden)" if check else ""))


if __name__ == "__main__":
    main()
