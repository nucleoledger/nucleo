// Las filas del dictamen de la página, en un fichero propio para poder probarlas.
//
// La regla (D.5 del Sprint 7d): con valid=false NINGUNA fila muestra un ✔ sin
// calificar. Las firmas del bloque y del recibo se comprueban contra claves que
// vienen de la política, pero si la cadena de atestación no verifica —clave del
// log equivocada, quórum no alcanzado— esas comprobaciones son verdades LOCALES:
// dicen que unos bytes cuadran con una clave, no que esa clave sea de alguien. La
// segunda auditoría adversarial enseñó tres ✔ debajo de un ✘ y con razón.
window.NUCLEO_DICTAMEN = function (r) {
  const ok = r.valid;
  // Una verdad local, calificada: solo con veredicto positivo es un ✔ a secas.
  const local = (verificado, texto) => {
    if (verificado !== true) return verificado === false ? "✘ NO verifica" : "— no se pudo comprobar";
    return ok ? "✔ " + texto : "◐ cuadra localmente, pero no ancla nada: la cadena de atestación no verificó";
  };
  const filas = [
    ["bloque", r.blockIndex === null ? "—" : String(r.blockIndex)],
    [
      "destinatario",
      r.recipient === null || r.recipient === undefined
        ? "—"
        : ok && r.receiptSignatureVerified === true
          ? r.recipient + "  (firmado por el emisor)"
          : r.recipient + "  ✘ NO VERIFICADO — nada respalda este nombre",
    ],
    ["firma del recibo", local(r.receiptSignatureVerified, "verificada — el destinatario y el texto están firmados")],
    ["firma del bloque", local(r.blockSignatureVerified, "verificada contra la clave del emisor de la política")],
    ["log", r.checkpoint?.origin ?? "—"],
    ["testigos que verifican", r.cosigners.length ? r.cosigners.join(", ") : "ninguno"],
  ];
  // La firma post-cuántica del log: ML-DSA-44 (ADR-007, ADR-034 §D). Este navegador NO la
  // verifica —WebCrypto no tiene ML-DSA—, y "present-unverified" no puede parecer una
  // comprobación superada: ni ✔ ni ◐, y la frase dice dónde se verifica de verdad. Con la
  // clave en la política (logMLDSAKey), el SDK sí exige la línea y su longitud, y un
  // recibo sin ella no llega aquí: es un ✘ con su razón. Sin veredicto positivo no hay
  // fila: las razones ya dicen qué falló.
  if (ok && r.logMLDSA === "present-unverified") {
    const sinClave = r.logMLDSANote && r.logMLDSANote !== "este verificador no implementa ML-DSA-44";
    filas.push([
      "firma post-cuántica del log",
      "⚠ firma post-cuántica presente, NO verificada: este verificador no implementa ML-DSA-44; " +
        "para verificarla, `nucleo verify-receipt` (nucleo verify-receipt --receipt RECIBO --policy-file POLÍTICA)" +
        (sinClave ? ". Además, tu política no fija su clave (logMLDSAKey): ni siquiera se exige que esté" : ""),
    ]);
  } else if (ok && r.logMLDSA === "absent") {
    filas.push([
      "firma post-cuántica del log",
      "ausente: el checkpoint no trae firma ML-DSA-44 del log, y tu política no la exige (logMLDSAKey)",
    ]);
  }
  if (r.ignoredSignatures.length) {
    filas.push(["firmas ignoradas", r.ignoredSignatures.join(", ") + " (claves que no conoces)"]);
  }
  return filas;
};

// La huella de la política (ADR-036, PROTOCOL 0.10-draft §3.4), junto al veredicto. Sin huella
// esperada, la página la enseña agrupada para que se compare con la del contrato; con una,
// dice «coincide» o «NO coincide», bien visible. Devuelve null si la política no tenía huella
// (no era válida). esperada ya viene normalizada (64 cifras) o vacía.
//
// Además del texto (titulo, detalle), devuelve la huella en sus ocho grupos de 8 cifras: la
// página pinta cada grupo como una pieza que no se parte (Sprint 47b), y con «NO coincide»
// pone las dos huellas una encima de otra y señala el primer grupo distinto.
window.NUCLEO_HUELLA = function (r, esperada) {
  const h = r.policyFingerprint;
  if (!h) return null;
  const grupos = (x) => x.match(/.{8}/g);
  const agrupada = (x) => grupos(x).join(" ");
  if (!esperada) {
    const prefijo = r.valid ? "Verificado con la política de huella" : "Comprobado con la política de huella";
    return {
      estado: "sin-esperada",
      clase: "info",
      titulo: prefijo + " " + agrupada(h),
      detalle: "Compárala con la de tu contrato: la del anexo firmado por el emisor. Si no coinciden, esta no es su política.",
      prefijo,
      grupos: grupos(h),
    };
  }
  if (h === esperada) {
    return {
      estado: "coincide",
      clase: "ok",
      titulo: "✔ La huella de la política coincide con la esperada",
      detalle: agrupada(h),
      grupos: grupos(h),
    };
  }
  const g = grupos(h);
  const e = grupos(esperada);
  const primero = g.findIndex((x, i) => x !== e[i]);
  return {
    estado: "no-coincide",
    clase: "mal",
    titulo: "✘ La huella de la política NO coincide con la esperada",
    detalle: "esta política: " + agrupada(h) + " · esperada: " + agrupada(esperada) +
      ". No es la política de tu contrato: pide al emisor la que corresponde al anexo firmado.",
    grupos: g,
    gruposEsperada: e,
    primerDistinto: primero,
    // El color no basta (daltonismo, impresión en blanco y negro): la frase dice dónde.
    difiere: "Difieren desde el grupo " + (primero + 1) + " de 8 (resaltado)" +
      (primero === 0 ? ": ya el primero es distinto." : "; los anteriores son iguales."),
    consejo: "No es la política de tu contrato: pide al emisor la que corresponde al anexo firmado.",
  };
};

// NUCLEO_HUELLA_HTML pinta el bloque de la huella. Cada grupo de 8 cifras va en un
// <span class="grupo"> con white-space:nowrap: la línea solo se parte ENTRE grupos, nunca a
// mitad de uno (una huella partida en «3fb8 / 0f02» se compara mal a ojo). Con «NO
// coincide», «esta política» y «esperada» van en dos filas de la misma rejilla, en
// monoespaciada, así que sus grupos caen uno encima del otro también cuando la línea se
// parte (las dos columnas tienen el mismo ancho). Todo lo que entra se escapa.
window.NUCLEO_HUELLA_HTML = function (hu, conLimite) {
  if (!hu) return "";
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const huella = (gs, marca) => '<span class="huella-hex">' + gs.map((x, i) =>
    i === marca
      ? '<mark class="grupo distinto">' + esc(x) + "</mark>"
      : '<span class="grupo">' + esc(x) + "</span>").join(" ") + "</span>";
  const limite = conLimite
    ? '<p class="limite">Una página manipulada puede decir «coincide» sin que sea cierto: para eso, una copia guardada en tu disco, o la CLI o el SDK.</p>'
    : "";
  let cuerpo;
  if (hu.estado === "sin-esperada") {
    cuerpo = '<p class="huella-titulo">' + esc(hu.prefijo) + " " + huella(hu.grupos, -1) + "</p>" +
      "<p>" + esc(hu.detalle) + "</p>";
  } else if (hu.estado === "coincide") {
    cuerpo = '<p class="huella-titulo">' + esc(hu.titulo) + "</p>" +
      '<p class="huella-mono">' + huella(hu.grupos, -1) + "</p>";
  } else {
    cuerpo = '<p class="huella-titulo">' + esc(hu.titulo) + "</p>" +
      '<div class="huella-par">' +
        '<span class="rotulo">esta política:</span>' + huella(hu.grupos, hu.primerDistinto) +
        '<span class="rotulo">esperada:</span>' + huella(hu.gruposEsperada, hu.primerDistinto) +
      "</div>" +
      '<p class="difiere">' + esc(hu.difiere) + "</p>" +
      "<p>" + esc(hu.consejo) + "</p>";
  }
  return '<div class="huella ' + esc(hu.clase) + '" data-estado="' + esc(hu.estado) + '">' + cuerpo + limite + "</div>";
};

// SIN_DATOS_NO_COINCIDE sustituye, con «NO coincide», la tabla del recibo y los relojes: con
// una política que no es la de tu contrato, «no se pudo comprobar» y «SIN TIEMPO
// DEMOSTRABLE» no dicen nada útil y parecen un resultado. Una sola línea dice por qué no hay
// datos; el veredicto sigue siendo «Recibo NO válido».
window.NUCLEO_SIN_DATOS_NO_COINCIDE =
  "No se muestran los datos del recibo: verificarlo con una política que no es la de tu contrato no demuestra nada.";

// NUCLEO_MOTIVO traduce los motivos que son un literal fijo para máquinas a una frase. El de la
// huella es el mismo en la CLI, TypeScript y PHP (policy_fingerprint_mismatch).
window.NUCLEO_MOTIVO = function (x) {
  if (x === "policy_fingerprint_mismatch") {
    return "La política no es la de tu contrato: su huella no es la esperada.";
  }
  return x;
};
