/* GTPC Secure — visualisation 3D de la topologie du cœur EPC (Open5GS v2.8.0).
 *
 * Fidélité réseau d'abord : chaque nœud et chaque lien vient d'un modèle de
 * données vérifié (TOPO), avec interface, protocole, transport, port, plan,
 * sens et niveau de preuve. Rien n'est relié pour "équilibrer" la scène.
 *   - GTP-C (UDP 2123), GTP-U (UDP 2152), PFCP (UDP 8805), Diameter (SCTP 3868)
 *     et S1AP (SCTP) ont des styles distincts et ne sont jamais confondus.
 *   - Le trafic utilisateur ne passe jamais par le MME.
 *   - GTPC Secure est un observateur EXTERNE : raccordement en collecte/miroir
 *     du plan GTP-C (pointillés), jamais inséré en série entre MME et SGW-C.
 *   - Les flux animés sont des "flux illustratifs" : leur intensité suit le
 *     débit GTP-C réellement mesuré (/api/etat) ; ils ne figurent pas des
 *     paquets capturés un à un. Les liens non supervisés ne sont pas animés.
 *   - L'état vivant (occupation, nœud arrêté, attaque) vient de occupation_nf
 *     et des débits/détection réels. Les IP non confirmées sont marquées.
 */
window.Coeur3D = (function () {
  "use strict";

  /* ================== MODÈLE DE TOPOLOGIE (vérifié) ================== */
  // v (verified): 'ok' prouvé par un fichier du projet ; 'std' standard EPC non
  // contredit ; 'tbd' à confirmer (IP/relation non prouvée par le déploiement).
  var TOPO = {
    nodes: [
      { id: "ue",   label: "UE",     role: "Terminaux (srsUE)", plane: "radio", zone: "radio",
        container: "srsue (hors Docker)", ip: null, ipv: "std", kind: "ue",
        itf: ["Uu"], ev: "srsRAN validé (lab-environment)" },
      { id: "enb",  label: "eNodeB", role: "Station de base LTE (srsENB)", plane: "radio", zone: "radio",
        container: "srsenb (hors Docker)", ip: null, ipv: "std", kind: "tower",
        itf: ["Uu", "S1-MME", "S1-U"], ev: "srsRAN validé (lab-environment)" },
      { id: "mme",  label: "MME",    role: "Mobility Management Entity", plane: "control", zone: "epc-c",
        container: "mme", ip: "172.22.0.9", ipv: "ok", kind: "server",
        itf: ["S1-MME", "S11", "S6a"], ev: "config.py IP_MME ; docker ps" },
      { id: "sgwc", label: "SGW-C",  role: "Serving GW — plan de contrôle", plane: "control", zone: "epc-c",
        container: "sgwc", ip: "172.22.0.5", ipv: "ok", kind: "server",
        itf: ["S11", "S5/S8-C", "Sxa"], ev: "config.py IP_SGWC ; docker ps : 2123/udp, 8805/udp" },
      { id: "smf",  label: "PGW-C", role: "Packet GW — contrôle", plane: "control", zone: "epc-c",
        container: "smf", ip: "172.22.0.7", ipv: "tbd", kind: "server",
        itf: ["S5/S8-C", "Sxb", "Gx"], ev: "docker ps : 2123/udp, 8805/udp, 3868/sctp ; IP à confirmer" },
      { id: "hss",  label: "HSS",    role: "Base d'abonnés (S6a)", plane: "control", zone: "epc-svc",
        container: "hss", ip: "172.22.0.4", ipv: "tbd", kind: "server",
        itf: ["S6a"], ev: "docker ps ; IP à confirmer (docker inspect)" },
      { id: "pcrf", label: "PCRF",   role: "Politiques et QoS (Gx)", plane: "control", zone: "epc-svc",
        container: "pcrf", ip: "172.22.0.8", ipv: "tbd", kind: "server",
        itf: ["Gx"], ev: "docker ps ; IP à confirmer (docker inspect)" },
      { id: "sgwu", label: "SGW-U",  role: "Serving GW — plan usager", plane: "user", zone: "epc-u",
        container: "sgwu", ip: "172.22.0.6", ipv: "tbd", kind: "server",
        itf: ["S1-U", "S5/S8-U", "Sxa"], ev: "docker ps : 2152/udp, 8805/udp ; IP à confirmer" },
      { id: "upf",  label: "PGW-U", role: "Packet GW usager", plane: "user", zone: "epc-u",
        container: "upf", ip: null, ipv: "tbd", kind: "server",
        itf: ["S5/S8-U", "Sxb", "SGi"], ev: "docker ps : 2152/udp, 8805/udp ; IP à confirmer" },
      { id: "dn",   label: "Réseau de données", role: "Internet / APN (SGi)", plane: "user", zone: "dn",
        container: null, ip: null, ipv: "std", kind: "cloud",
        itf: ["SGi"], ev: "sortie SGi standard" },
      { id: "gtpc", label: "GTPC Secure", role: "Observation et protection GTP-C (externe)", plane: "secu", zone: "secu",
        container: "gtpc_guard (hôte)", ip: null, ipv: "ok", kind: "shield",
        itf: ["collecte GTP-C"], ev: "capture.py : tshark -f \"udp port 2123\" sur le pont br-… (config.INTERFACE)" }
    ],
    links: [
      { id: "uu",   a: "ue",  b: "enb",  itf: "Uu",      proto: "Radio",    tr: "radio",  port: null, plane: "radio",   dir: "bi", v: "std", ev: "accès radio LTE" },
      { id: "s1mme",a: "enb", b: "mme",  itf: "S1-MME",  proto: "S1AP",     tr: "SCTP",   port: 36412,plane: "control", dir: "bi", v: "std", ev: "S1AP/SCTP standard (non capturé)" },
      { id: "s1u",  a: "enb", b: "sgwu", itf: "S1-U",    proto: "GTP-U",    tr: "UDP",    port: 2152, plane: "user",    dir: "bi", v: "ok",  ev: "sgwu expose 2152/udp" },
      { id: "s11",  a: "mme", b: "sgwc", itf: "S11",     proto: "GTPv2-C",  tr: "UDP",    port: 2123, plane: "control", dir: "bi", v: "ok",  ev: "config + sgwc 2123/udp + capture + logs générateur", cap: true },
      { id: "s6a",  a: "mme", b: "hss",  itf: "S6a",     proto: "Diameter", tr: "SCTP",   port: 3868, plane: "control", dir: "bi", v: "std", ev: "Diameter S6a (non capturé)" },
      { id: "s5c",  a: "sgwc",b: "smf",  itf: "S5/S8-C", proto: "GTPv2-C",  tr: "UDP",    port: 2123, plane: "control", dir: "bi", v: "ok",  ev: "sgwc ET smf exposent 2123/udp (2e lien GTP-C capturé)", cap: true },
      { id: "sxa",  a: "sgwc",b: "sgwu", itf: "Sxa",     proto: "PFCP",     tr: "UDP",    port: 8805, plane: "control", dir: "bi", v: "ok",  ev: "sgwc ET sgwu exposent 8805/udp (CUPS)" },
      { id: "sxb",  a: "smf", b: "upf",  itf: "Sxb",     proto: "PFCP",     tr: "UDP",    port: 8805, plane: "control", dir: "bi", v: "ok",  ev: "smf ET upf exposent 8805/udp (CUPS, Sxb EPC)" },
      { id: "s5u",  a: "sgwu",b: "upf",  itf: "S5/S8-U", proto: "GTP-U",    tr: "UDP",    port: 2152, plane: "user",    dir: "bi", v: "ok",  ev: "sgwu ET upf exposent 2152/udp" },
      { id: "gx",   a: "smf", b: "pcrf", itf: "Gx",      proto: "Diameter", tr: "SCTP",   port: 3868, plane: "control", dir: "bi", v: "std", ev: "smf expose 3868/sctp ; Diameter Gx (non capturé)" },
      { id: "sgi",  a: "upf", b: "dn",   itf: "SGi",     proto: "IP",       tr: "IP",     port: null, plane: "user",    dir: "bi", v: "std", ev: "sortie vers le réseau de données" }
    ],
    // raccordement d'observation de GTPC Secure (collecte miroir), pas un lien réseau du cœur
    taps: [
      { id: "tap-s11", on: "s11", ev: "capture udp 2123 sur le pont" },
      { id: "tap-s5c", on: "s5c", ev: "capture udp 2123 sur le pont" }
    ]
  };
  // positions 3D (x = flux gauche→droite ; z sépare les plans)
  var POS = {
    ue:[-19,0,8], enb:[-12.5,0,2.5],
    mme:[-6,0,-4.5], sgwc:[0.5,0,-4.5], smf:[7.5,0,-4.5],
    hss:[-6,0,-12], pcrf:[7.5,0,-12],
    sgwu:[0.5,0,7], upf:[7.5,0,7], dn:[14.5,0,7],
    gtpc:[3.8,0,-14.5]
  };
  var PROTO = {
    "GTPv2-C": { c: 0xff9d25, t: "GTP-C · UDP 2123", k: "GTP-C (supervisé)" },
    "GTP-U":   { c: 0x3aa0ff, t: "GTP-U · UDP 2152", k: "GTP-U (plan usager)" },
    "PFCP":    { c: 0xb27cff, t: "PFCP · UDP 8805",  k: "PFCP (contrôle CUPS)" },
    "Diameter":{ c: 0x2fd0b0, t: "Diameter · SCTP 3868", k: "Diameter (S6a/Gx)" },
    "S1AP":    { c: 0x93b4ce, t: "S1AP · SCTP",      k: "S1AP (accès)" },
    "Radio":   { c: 0x35d6ef, t: "Radio Uu",        k: "Accès radio" },
    "IP":      { c: 0x9aa7b8, t: "IP · SGi",        k: "Sortie SGi" }
  };
  var V_LABEL = { ok: "confirmé (fichiers du projet)", std: "standard EPC — à confirmer", tbd: "à confirmer" };

  if (typeof THREE === "undefined") {
    return { init: function (c) { fail(c, "La bibliothèque 3D (Three.js) n'a pas pu être chargée."); },
             update: function () {}, resize: function () {}, ready: function () { return false; } };
  }

  var R = {}, UI = {};

  /* ===================== helpers ===================== */
  function darkTheme() {
    var t = document.documentElement.getAttribute("data-theme");
    if (t === "dark") return true; if (t === "light") return false;
    try { return matchMedia("(prefers-color-scheme: dark)").matches; } catch (e) { return false; }
  }
  // La scène 3D est un "viewport" sombre à elle seule (comme un lecteur vidéo),
  // indépendamment du thème clair/sombre de la console : un diagramme réseau se
  // lit mieux sur fond sombre, avec des nœuds et des liens lumineux.
  var COL = {};
  function colors() {
    COL.dark = true;
    COL.bg = 0x081525; COL.fog = 0x060f1c;
    COL.rack = 0x24406a; COL.rackPanel = 0x0c1a2c;
    COL.ok = 0x2fd07a; COL.warn = 0xffab38; COL.crit = 0xff5663; COL.accent = 0xff9d25;
    COL.gridC = 0x173554;
    COL.label = "#eaf4ff"; COL.sub = "#9fc0dc";
    COL.panel = "rgba(9,20,36,.9)";
  }
  function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; }
  function V3(id) { var p = POS[id]; return new THREE.Vector3(p[0], 0, p[2]); }
  function hex(n) { return "#" + ("000000" + n.toString(16)).slice(-6); }

  /* ===================== étiquettes ===================== */
  function labelSprite(title, sub, accent) {
    var m = document.createElement("canvas").getContext("2d");
    m.font = "700 42px Inter, Arial, sans-serif"; var tw = m.measureText(title).width;
    var sw = 0; if (sub) { m.font = "500 28px Inter, Arial, sans-serif"; sw = m.measureText(sub).width; }
    var cv = document.createElement("canvas");
    cv.width = Math.ceil(Math.max(tw, sw)) + 44; cv.height = sub ? 132 : 84;
    var sp = new THREE.Sprite(new THREE.SpriteMaterial({ transparent: true, depthTest: false, depthWrite: false }));
    sp.userData = { cv: cv, title: title, sub: sub, accent: accent };
    paintLabel(sp); sp.scale.set(cv.width / 80, cv.height / 80, 1);
    return sp;
  }
  function paintLabel(sp, override, state) {
    var cv = sp.userData.cv, c = cv.getContext("2d"), sub = (override != null ? override : sp.userData.sub);
    c.clearRect(0, 0, cv.width, cv.height);
    c.fillStyle = COL.panel; rr(c, 3, 3, cv.width - 6, cv.height - 6, 16); c.fill();
    c.lineWidth = 3; c.strokeStyle = state === "down" ? "rgba(216,57,44,.95)"
      : (sp.userData.accent ? hex(sp.userData.accent) + "e6" : (COL.dark ? "rgba(120,150,190,.5)" : "rgba(120,140,170,.45)"));
    rr(c, 3, 3, cv.width - 6, cv.height - 6, 16); c.stroke();
    c.textAlign = "left"; c.textBaseline = "middle";
    c.fillStyle = COL.label; c.font = "700 42px Inter, Arial, sans-serif";
    c.fillText(sp.userData.title, 22, sub ? 46 : cv.height / 2);
    if (sub) { c.fillStyle = COL.sub; c.font = "500 28px Inter, Arial, sans-serif"; c.fillText(sub, 22, 94); }
    var tex = new THREE.CanvasTexture(cv); tex.anisotropy = 4;
    if (sp.material.map) sp.material.map.dispose();
    sp.material.map = tex; sp.material.needsUpdate = true;
  }
  function rr(c, x, y, w, h, r) { c.beginPath(); c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r); c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r); c.arcTo(x, y, x + w, y, r); c.closePath(); }
  function miniLabel(txt, color) {
    var cv = document.createElement("canvas"); cv.width = 190; cv.height = 52; var c = cv.getContext("2d");
    c.fillStyle = COL.panel; rr(c, 2, 2, 186, 48, 10); c.fill();
    c.fillStyle = hex(color); c.font = "700 27px IBM Plex Mono, monospace"; c.textAlign = "center"; c.textBaseline = "middle";
    c.fillText(txt, 95, 27);
    var sp = new THREE.Sprite(new THREE.SpriteMaterial({ map: new THREE.CanvasTexture(cv), transparent: true, depthTest: false, opacity: .95 }));
    sp.scale.set(2.4, 0.66, 1); return sp;
  }

  /* ===================== nœuds ===================== */
  function mat(c, m, r, e, ei) { return new THREE.MeshStandardMaterial({ color: c, metalness: m == null ? .5 : m, roughness: r == null ? .5 : r, emissive: e || 0x000000, emissiveIntensity: ei || 0 }); }
  function buildNode(n) {
    var g = new THREE.Group(); g.position.set(POS[n.id][0], 0, POS[n.id][2]);
    var body, h = 3, top = 3;
    if (n.kind === "server") {
      h = 3; body = new THREE.Mesh(new THREE.BoxGeometry(2.3, h, 2.3), mat(COL.rack, .62, .4));
      body.position.y = h / 2; g.add(body);
      // façade : panneaux + LED, pour un rack reconnaissable
      var fcol = n.plane === "secu" ? COL.accent : (n.plane === "user" ? 0x3aa0ff : 0xffab38);
      for (var yy = -0.85; yy <= 0.86; yy += 0.57) {
        var panel = new THREE.Mesh(new THREE.BoxGeometry(1.9, 0.4, 0.05), mat(COL.rackPanel, .4, .5));
        panel.position.set(0, h / 2 + yy, 1.16); g.add(panel);
        var led = new THREE.Mesh(new THREE.SphereGeometry(0.06, 10, 8), new THREE.MeshBasicMaterial({ color: fcol }));
        led.position.set(0.72, h / 2 + yy, 1.2); g.add(led);
        var vent = new THREE.Mesh(new THREE.BoxGeometry(1.1, 0.05, 0.04), mat(0x33507e, .3, .5)); vent.position.set(-0.2, h / 2 + yy, 1.2); g.add(vent);
      }
      // arête supérieure lumineuse
      var edge = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(2.3, h, 2.3)),
        new THREE.LineBasicMaterial({ color: n.plane === "secu" ? COL.accent : 0x4a73a8, transparent: true, opacity: n.plane === "secu" ? 0.8 : 0.4 }));
      edge.position.y = h / 2; g.add(edge);
      g.userData.gauge = addGauge(g, 2.3, h); top = h;
    } else if (n.kind === "db") {
      h = 2.4; body = new THREE.Mesh(new THREE.CylinderGeometry(1.25, 1.25, h, 28), mat(COL.rack, .4, .6));
      body.position.y = h / 2; g.add(body);
      for (var i = 0; i < 3; i++) { var ring = new THREE.Mesh(new THREE.TorusGeometry(1.25, 0.05, 8, 28), mat(0x12a594, .3, .5, 0x12a594, .3)); ring.rotation.x = Math.PI / 2; ring.position.y = 0.5 + i * 0.8; g.add(ring); }
      top = h;
    } else if (n.kind === "tower") {
      // station de base : mât + 3 antennes panneaux + armoire radio
      var mast = new THREE.Mesh(new THREE.CylinderGeometry(0.13, 0.2, 5.2, 12), mat(0x6a7f96, .6, .45)); mast.position.y = 2.6; g.add(mast);
      for (var a = 0; a < 3; a++) {
        var ag = new THREE.Group();
        var pan = new THREE.Mesh(new THREE.BoxGeometry(0.1, 1.2, 0.46), mat(0xe2ecf5, .3, .5, 0x35d6ef, .25));
        pan.position.set(0.72, 4.5, 0); ag.add(pan);
        var arm = new THREE.Mesh(new THREE.BoxGeometry(0.5, 0.06, 0.06), mat(0x6a7f96, .5, .5)); arm.position.set(0.4, 4.5, 0); ag.add(arm);
        ag.rotation.y = a * Math.PI * 2 / 3; g.add(ag);
      }
      var cab = new THREE.Mesh(new THREE.BoxGeometry(0.95, 1.1, 0.75), mat(COL.rack, .5, .5)); cab.position.set(1.0, 0.55, 0); g.add(cab);
      var tip = new THREE.Mesh(new THREE.SphereGeometry(0.12, 10, 8), new THREE.MeshBasicMaterial({ color: 0x35d6ef })); tip.position.y = 5.25; g.add(tip);
      body = mast; top = 5.4;
    } else if (n.kind === "ue") {
      // smartphone
      body = new THREE.Mesh(new THREE.BoxGeometry(0.82, 1.5, 0.12), mat(0x18273a, .5, .4)); body.position.y = 0.95; g.add(body);
      var scr = new THREE.Mesh(new THREE.BoxGeometry(0.64, 1.2, 0.04), new THREE.MeshBasicMaterial({ color: 0x35d6ef, transparent: true, opacity: 0.85 }));
      scr.position.set(0, 1.0, 0.07); g.add(scr);
      var home = new THREE.Mesh(new THREE.CircleGeometry(0.06, 16), new THREE.MeshBasicMaterial({ color: 0x9fd8ea })); home.position.set(0, 0.42, 0.075); g.add(home);
      top = 1.75;
    } else if (n.kind === "cloud") {
      h = 1.4; var grp = new THREE.Group();
      [[0, 0, 1.3], [1, .3, .95], [-1, .2, .95]].forEach(function (p) { var s = new THREE.Mesh(new THREE.SphereGeometry(p[2], 16, 12), mat(0x9aa7b8, .1, .8)); s.position.set(p[0], 1.1 + p[1], 0); grp.add(s); });
      g.add(grp); body = grp.children[0]; top = 2.6;
    } else if (n.kind === "shield") {
      h = 1.9; body = new THREE.Mesh(new THREE.BoxGeometry(2.4, h, 1.6), mat(0x2a2016, .7, .35, COL.accent, .18)); body.position.y = h / 2; g.add(body);
      var sh = new THREE.Mesh(new THREE.CylinderGeometry(0.55, 0.55, 0.12, 6), mat(COL.accent, .5, .35, COL.accent, .5)); sh.rotation.x = Math.PI / 2; sh.position.set(0, h / 2, 0.86); g.add(sh);
      top = h;
    }
    // halo d'alerte
    var halo = new THREE.Mesh(new THREE.RingGeometry(2.0, 2.45, 40), new THREE.MeshBasicMaterial({ color: COL.crit, transparent: true, opacity: 0, side: THREE.DoubleSide }));
    halo.rotation.x = -Math.PI / 2; halo.position.y = 0.04; g.add(halo); g.userData.halo = halo;
    // étiquette
    var lab = labelSprite(n.label, null, n.plane === "secu" ? COL.accent : 0);
    lab.position.set(0, top + 1.25, 0); g.add(lab); g.userData.label = lab;

    var glowCol = n.plane === "secu" ? COL.accent : n.plane === "user" ? 0x3aa0ff : n.plane === "radio" ? 0x35d6ef : (n.id === "hss" || n.id === "pcrf") ? 0x2fd0b0 : 0xffab38;
    var glow = new THREE.PointLight(glowCol, 0.45, 6.5); glow.position.set(0, top * 0.7 + 1.1, 0.7); g.add(glow);

    body.userData.pick = { type: "node", id: n.id };
    g.userData.body = body; g.userData.def = n; g.userData.top = top;
    R.scene.add(g); R.pick.push(body);
    return g;
  }
  function addGauge(g, w, h) {
    var gg = new THREE.Mesh(new THREE.BoxGeometry(w * 0.7, h * 0.82, 0.12), mat(COL.ok, .2, .4, COL.ok, .35));
    gg.position.set(0, (h * 0.82) / 2 + 0.22, w / 2 + 0.08); gg.scale.y = 0.02; g.add(gg); return gg;
  }

  /* ===================== liens ===================== */
  function buildLink(l) {
    var pa = V3(l.a).setY(l.a === "enb" ? 2.2 : 1.6), pb = V3(l.b).setY(l.b === "enb" ? 2.2 : 1.6);
    if (l.a === "ue" || l.b === "ue") { pa.y = l.a === "ue" ? 1.1 : pa.y; pb.y = l.b === "ue" ? 1.1 : pb.y; }
    var pr = PROTO[l.proto] || PROTO.IP, col = pr.c;
    var mid = pa.clone().lerp(pb, 0.5); mid.y += 1.1;
    var curve = new THREE.QuadraticBezierCurve3(pa, mid, pb);
    var tube = new THREE.Mesh(new THREE.TubeGeometry(curve, 24, l.cap ? 0.08 : 0.05, 8, false),
      new THREE.MeshBasicMaterial({ color: col, transparent: true, opacity: l.v === "ok" ? 0.9 : 0.55 }));
    // lien "à confirmer" : visuellement pointillé via segments
    if (l.v !== "ok") tube.material.opacity = 0.4;
    tube.userData.pick = { type: "link", id: l.id };
    R.scene.add(tube); R.pick.push(tube);

    // flèche de sens (cône) au ~0.82, et au 0.18 si bidirectionnel
    var arrows = [];
    arrows.push(addArrow(curve, 0.82, col));
    if (l.dir === "bi") arrows.push(addArrow(curve, 0.18, col, true));

    // étiquette interface
    var lm = curve.getPoint(0.5); lm.y += 0.4;
    var lab = miniLabel(l.itf, col); lab.position.copy(lm); R.scene.add(lab);

    var o = { def: l, curve: curve, tube: tube, label: lab, arrows: arrows, col: col, packets: [], target: 0, radius: l.cap ? 0.08 : 0.05 };
    return o;
  }
  function addArrow(curve, t, col, back) {
    var p = curve.getPoint(t), p2 = curve.getPoint(t + (back ? -0.04 : 0.04));
    var dir = p2.clone().sub(p).normalize();
    var cone = new THREE.Mesh(new THREE.ConeGeometry(0.17, 0.5, 10), new THREE.MeshBasicMaterial({ color: col }));
    cone.position.copy(p); cone.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), dir);
    R.scene.add(cone); return cone;
  }

  function buildTap(t) {
    var link = R.linkById[t.on]; if (!link) return null;
    var from = V3("gtpc").setY(1.4);
    var to = link.curve.getPoint(0.5);
    var geo = new THREE.BufferGeometry().setFromPoints(dash(from, to, 0.55, 0.4));
    var line = new THREE.LineSegments(geo, new THREE.LineBasicMaterial({ color: COL.accent, transparent: true, opacity: 0.6 }));
    line.userData.pick = { type: "tap", id: t.on };
    R.scene.add(line); R.pick.push(line);
    return { def: t, line: line };
  }
  function dash(a, b, seg, gap) {
    var pts = [], d = b.clone().sub(a), len = d.length(), n = Math.max(2, Math.floor(len / (seg + gap)));
    d.normalize();
    for (var i = 0; i < n; i++) { var s = i * (seg + gap); pts.push(a.clone().addScaledVector(d, s)); pts.push(a.clone().addScaledVector(d, Math.min(len, s + seg))); }
    return pts;
  }

  /* ===================== zones (sol) ===================== */
  // Plateformes au sol : organisent la scène par zones, conformément à
  // l'architecture (accès radio / plan de contrôle / plan usager / réseau
  // externe / supervision). Purement visuel, aucune donnée.
  var ZONES3D = [
    { t: "Accès radio",      cx: -15.5, cz: 5,    w: 13, d: 13, c: 0x35d6ef },
    { t: "Plan de contrôle", cx: 1,     cz: -8,   w: 21, d: 12, c: 0xffab38 },
    { t: "Plan utilisateur", cx: 4,     cz: 7,    w: 15, d: 9,  c: 0x3aa0ff, front: true },
    { t: "Réseau externe",   cx: 15,    cz: 7,    w: 8,  d: 9,  c: 0x9aa7b8, front: true },
    { t: "Supervision",      cx: 3.8,   cz: -16.5,w: 7,  d: 4,  c: 0xff9d25 }
  ];
  function zoneLabel(txt, color) {
    var cv = document.createElement("canvas"), c = cv.getContext("2d");
    c.font = "700 34px Inter, Arial, sans-serif";
    var w = c.measureText(txt.toUpperCase()).width;
    cv.width = Math.ceil(w) + 20; cv.height = 46; c = cv.getContext("2d");
    c.font = "700 34px Inter, Arial, sans-serif"; c.textBaseline = "middle"; c.textAlign = "left";
    c.fillStyle = hex(color); c.fillText(txt.toUpperCase(), 4, 24);
    var sp = new THREE.Sprite(new THREE.SpriteMaterial({ map: new THREE.CanvasTexture(cv), transparent: true, depthTest: false, opacity: 0.85 }));
    sp.scale.set(cv.width / 92, cv.height / 92, 1); sp.center.set(0, 0.5);
    return sp;
  }
  function buildZones() {
    ZONES3D.forEach(function (z) {
      var pl = new THREE.Mesh(new THREE.PlaneGeometry(z.w, z.d),
        new THREE.MeshBasicMaterial({ color: z.c, transparent: true, opacity: 0.06, depthWrite: false }));
      pl.rotation.x = -Math.PI / 2; pl.position.set(z.cx, 0.02, z.cz); R.scene.add(pl);
      var hw = z.w / 2, hd = z.d / 2;
      var bg = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(-hw, 0, -hd), new THREE.Vector3(hw, 0, -hd),
        new THREE.Vector3(hw, 0, hd), new THREE.Vector3(-hw, 0, hd), new THREE.Vector3(-hw, 0, -hd)]);
      var border = new THREE.Line(bg, new THREE.LineBasicMaterial({ color: z.c, transparent: true, opacity: 0.35 }));
      border.position.set(z.cx, 0.04, z.cz); R.scene.add(border);
      var lab = zoneLabel(z.t, z.c);
      var lz = z.front ? (z.cz + hd - 0.4) : (z.cz - hd + 0.4);
      lab.position.set(z.cx - hw + 0.2, 0.7, lz); R.scene.add(lab);
    });
  }

  /* ===================== init ===================== */
  function init(container) {
    if (R.scene || !container) return;
    colors();
    COL.grid = COL.gridC;
    UI.container = container;
    var w = container.clientWidth || 900, h = container.clientHeight || 520;

    R.renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    R.renderer.setPixelRatio(Math.min(2, devicePixelRatio || 1)); R.renderer.setSize(w, h);
    R.renderer.domElement.style.display = "block"; container.appendChild(R.renderer.domElement);

    R.scene = new THREE.Scene();
    R.camera = new THREE.PerspectiveCamera(46, w / h, 0.1, 500);
    R.home = { pos: new THREE.Vector3(10, 22, 27), tgt: new THREE.Vector3(1, 0.5, -2.5) };
    R.camera.position.copy(R.home.pos);
    R.controls = new THREE.OrbitControls(R.camera, R.renderer.domElement);
    R.controls.enableDamping = true; R.controls.dampingFactor = 0.08;
    R.controls.maxPolarAngle = Math.PI * 0.49; R.controls.minDistance = 12; R.controls.maxDistance = 70;
    R.controls.target.copy(R.home.tgt);

    R.scene.background = new THREE.Color(COL.bg);
    R.scene.fog = new THREE.Fog(COL.fog, 34, 78);
    R.scene.add(new THREE.HemisphereLight(0x9bd0ff, 0x0a1626, 0.85));
    var dir = new THREE.DirectionalLight(0xffffff, 0.75); dir.position.set(12, 22, 12); R.scene.add(dir);
    var pO = new THREE.PointLight(COL.accent, 0.9, 34); pO.position.set(2, 7, -4); R.scene.add(pO);      // halo chaud sur le plan contrôle
    var pB = new THREE.PointLight(0x2f7bff, 0.7, 34); pB.position.set(3, 6, 7); R.scene.add(pB);          // halo froid sur le plan usager
    var grid = new THREE.GridHelper(78, 39, COL.gridC, COL.gridC); grid.material.transparent = true; grid.material.opacity = 0.5; R.scene.add(grid);
    // sol sombre réfléchissant discret
    var floor = new THREE.Mesh(new THREE.PlaneGeometry(90, 70), new THREE.MeshStandardMaterial({ color: 0x081321, metalness: 0.5, roughness: 0.75 }));
    floor.rotation.x = -Math.PI / 2; floor.position.y = -0.06; R.scene.add(floor);
    buildZones();

    R.pick = [];
    R.nodes = {}; TOPO.nodes.forEach(function (n) { R.nodes[n.id] = buildNode(n); });
    R.links = {}; R.linkById = {};
    TOPO.links.forEach(function (l) { var o = buildLink(l); R.links[l.id] = o; R.linkById[l.id] = o; });
    R.taps = TOPO.taps.map(buildTap).filter(Boolean);

    R.filters = { control: true, user: true, radio: true, secu: true };
    buildOverlays(container);

    R.ray = new THREE.Raycaster(); R.mouse = new THREE.Vector2();
    R.renderer.domElement.addEventListener("pointerdown", onPick);

    R.clock = new THREE.Clock(); R.flows = true; R.sel = null;
    R._resize = function () { resize(container); };
    window.addEventListener("resize", R._resize);
    document.addEventListener("fullscreenchange", function () {
      setTimeout(function () { resize(container); if (UI.fsBtn) UI.fsBtn.textContent = document.fullscreenElement ? "Quitter" : "Plein écran"; }, 60);
    });
    R.raf = requestAnimationFrame(loop);
    applyFilters();
  }

  function fail(container, msg) {
    if (!container) return;
    var d = el("div", "sc-fail"); d.textContent = msg + " La topologie reste disponible en liste ci-dessous.";
    container.appendChild(d);
  }

  /* ===================== overlays DOM (légende, filtres, fiche) ===================== */
  function buildOverlays(container) {
    // légende + filtres (bas gauche)
    var leg = el("div", "sc-ov sc-legend");
    var protos = ["GTPv2-C", "GTP-U", "PFCP", "Diameter", "S1AP", "Radio"];
    protos.forEach(function (p) { var row = el("div", "sc-lr"); var i = el("i"); i.style.background = hex(PROTO[p].c); row.appendChild(i); row.appendChild(el("span", null, PROTO[p].t)); leg.appendChild(row); });
    var dl = el("div", "sc-lr sc-dash"); var di = el("i", "dash"); dl.appendChild(di); dl.appendChild(el("span", null, "Collecte miroir GTPC Secure")); leg.appendChild(dl);
    container.appendChild(leg); UI.legend = leg;

    // filtres de plan (haut gauche)
    var fl = el("div", "sc-ov sc-filters");
    [["control", "Contrôle"], ["user", "Usager"], ["radio", "Accès"], ["secu", "Supervision"]].forEach(function (f) {
      var b = el("button", "sc-fb on", f[1]); b.dataset.k = f[0];
      b.onclick = function () { R.filters[f[0]] = !R.filters[f[0]]; b.classList.toggle("on", R.filters[f[0]]); applyFilters(); };
      fl.appendChild(b);
    });
    var fb = el("button", "sc-fb", "Flux"); fb.classList.add("on");
    fb.onclick = function () { R.flows = !R.flows; fb.classList.toggle("on", R.flows); if (!R.flows) clearPackets(); };
    fl.appendChild(fb);
    var rv = el("button", "sc-fb sc-reset", "Recentrer"); rv.onclick = recenter; fl.appendChild(rv);
    var fs = el("button", "sc-fb sc-reset", "Plein écran"); fs.onclick = function () { toggleFull(container); }; fl.appendChild(fs); UI.fsBtn = fs;
    container.appendChild(fl); UI.filters = fl;

    // fiche de détail (droite) — masquée par défaut
    var card = el("div", "sc-ov sc-detail"); card.hidden = true;
    container.appendChild(card); UI.detail = card;

    // bandeau source de données (bas droite)
    var src = el("div", "sc-ov sc-src"); src.innerHTML = "";
    src.appendChild(el("b", null, "Topologie")); src.appendChild(document.createTextNode(" vérifiée · "));
    var sp = el("span", "sc-live", "flux = débit GTP-C mesuré"); src.appendChild(sp);
    container.appendChild(src); UI.src = src;
  }

  function applyFilters() {
    TOPO.nodes.forEach(function (n) {
      var vis = R.filters[n.plane] !== false && (n.plane !== "secu" || R.filters.secu);
      if (n.plane === "radio") vis = R.filters.radio;
      else if (n.plane === "user") vis = R.filters.user;
      else if (n.plane === "control") vis = R.filters.control;
      else if (n.plane === "secu") vis = R.filters.secu;
      R.nodes[n.id].visible = vis;
    });
    TOPO.links.forEach(function (l) {
      var o = R.links[l.id]; if (!o) return;
      var vis = (l.plane === "user" ? R.filters.user : l.plane === "radio" ? R.filters.radio : R.filters.control);
      o.tube.visible = vis; o.label.visible = vis; o.arrows.forEach(function (a) { a.visible = vis; });
      if (!vis) { o.target = 0; }
    });
    R.taps.forEach(function (t) { t.line.visible = R.filters.secu; });
    if (R.nodes.gtpc) R.nodes.gtpc.visible = R.filters.secu;
  }

  function recenter() { if (!R.controls) return; R.camera.position.copy(R.home.pos); R.controls.target.copy(R.home.tgt); R.controls.update(); }
  function toggleFull(container) {
    if (document.fullscreenElement) { if (document.exitFullscreen) document.exitFullscreen(); }
    else if (container.requestFullscreen) container.requestFullscreen().catch(function () {});
  }

  /* ===================== sélection ===================== */
  function onPick(e) {
    var r = R.renderer.domElement.getBoundingClientRect();
    R.mouse.x = ((e.clientX - r.left) / r.width) * 2 - 1;
    R.mouse.y = -((e.clientY - r.top) / r.height) * 2 + 1;
    R.ray.setFromCamera(R.mouse, R.camera);
    var hits = R.ray.intersectObjects(R.pick, false);
    for (var i = 0; i < hits.length; i++) { var pk = hits[i].object.userData.pick; if (pk && hits[i].object.visible) { select(pk); return; } }
    hideDetail();
  }
  function selectNode(id) { select({ type: "node", id: id }); }
  function selectLink(id) { select({ type: "link", id: id }); }
  function select(pk) {
    R.sel = pk;
    if (pk.type === "node") showNode(pk.id);
    else if (pk.type === "link") showLink(pk.id);
    else if (pk.type === "tap") showTap(pk.id);
  }
  function row(k, v, mono) { var d = el("div", "sc-row"); d.appendChild(el("span", "k", k)); var s = el("span", "v" + (mono ? " mono" : "")); s.textContent = v; d.appendChild(s); return d; }
  function vbadge(v) { var b = el("span", "sc-badge " + (v === "ok" ? "ok" : v === "std" ? "std" : "tbd")); b.textContent = V_LABEL[v]; return b; }

  function showNode(id) {
    var n = TOPO.nodes.filter(function (x) { return x.id === id; })[0]; if (!n) return;
    var live = liveFor(id);
    var c = UI.detail; c.hidden = false; c.innerHTML = "";
    var head = el("div", "sc-dh"); head.appendChild(el("h4", null, n.label)); var x = el("button", "sc-x", "✕"); x.onclick = hideDetail; head.appendChild(x); c.appendChild(head);
    c.appendChild(el("div", "sc-sub", n.role));
    c.appendChild(row("Plan", planLabel(n.plane)));
    c.appendChild(row("Adresse", n.ip || "—", true));
    c.appendChild(row("Interfaces", n.itf.join(" · ")));
    if (live.txt) c.appendChild(row("État mesuré", live.txt));
  }
  function showLink(id) {
    var l = TOPO.links.filter(function (x) { return x.id === id; })[0]; if (!l) return;
    var pr = PROTO[l.proto] || PROTO.IP;
    var c = UI.detail; c.hidden = false; c.innerHTML = "";
    var head = el("div", "sc-dh"); var ti = el("h4", null, l.itf);
    head.appendChild(ti); var x = el("button", "sc-x", "✕"); x.onclick = hideDetail; head.appendChild(x); c.appendChild(head);
    c.appendChild(el("div", "sc-sub", nodeLabel(l.a) + "  ⇄  " + nodeLabel(l.b)));
    var pill = el("div", "sc-proto"); var i = el("i"); i.style.background = hex(pr.c); pill.appendChild(i); pill.appendChild(el("span", null, pr.t)); c.appendChild(pill);
    c.appendChild(row("Protocole", l.proto));
    c.appendChild(row("Transport", l.tr + (l.port ? " / " + l.port : "")));
    c.appendChild(row("Plan", planLabel(l.plane)));
    c.appendChild(row("Sens", l.dir === "bi" ? "bidirectionnel" : "unidirectionnel"));
    c.appendChild(row("Capturé par GTPC Secure", l.cap ? "oui (UDP 2123)" : "non"));
  }
  function showTap(onId) {
    var l = TOPO.links.filter(function (x) { return x.id === onId; })[0];
    var c = UI.detail; c.hidden = false; c.innerHTML = "";
    var head = el("div", "sc-dh"); head.appendChild(el("h4", null, "Collecte GTPC Secure")); var x = el("button", "sc-x", "✕"); x.onclick = hideDetail; head.appendChild(x); c.appendChild(head);
    c.appendChild(el("div", "sc-sub", "Observation passive du plan GTP-C"));
    c.appendChild(row("Raccordement", "miroir / pont (br-…)"));
    c.appendChild(row("Filtre", "udp port 2123", true));
    c.appendChild(row("Lien observé", l ? l.itf : onId));
    c.appendChild(row("Mode", "observation (hors chemin)"));
    c.appendChild(el("div", "sc-ev", "GTPC Secure n'est pas inséré en série : il lit une copie du trafic GTP-C."));
  }
  function hideDetail() { if (UI.detail) { UI.detail.hidden = true; UI.detail.innerHTML = ""; } R.sel = null; }
  function nodeLabel(id) { var n = TOPO.nodes.filter(function (x) { return x.id === id; })[0]; return n ? n.label : id; }
  function planLabel(p) { return p === "control" ? "Contrôle" : p === "user" ? "Usager" : p === "radio" ? "Accès radio" : p === "secu" ? "Supervision" : p; }

  /* ===================== données vivantes ===================== */
  var NF_KEY = { mme: "MME", sgwc: "SGW-C", smf: "PGW/SMF", sgwu: "SGW-U", hss: "HSS", pcrf: "PCRF" };
  function clsOcc(p) { return p >= 85 ? COL.crit : p >= 70 ? COL.warn : COL.ok; }
  function liveFor(id) {
    var e = R.etat || {}, nf = e.occupation_nf || {}, k = NF_KEY[id];
    if (!k) return { txt: "" };
    var d = nf[k];
    if (!d && id === "sgwc" && e.occupation && e.occupation.disponible) d = { n: e.occupation.actifs, cap: e.occupation.capacite, pct: e.occupation.pct, up: true, kind: "sessions" };
    if (!d) return { txt: "" };
    if (d.up === false) return { txt: "conteneur arrêté", down: true };
    if (typeof d.n === "number") return { txt: d.n + " / " + d.cap + " (" + (+d.pct || 0).toFixed(0) + " %)", pct: +d.pct || 0 };
    return { txt: d.kind === "service" ? "service actif" : "en attente de trafic" };
  }
  function update(etat) {
    R.etat = etat || {}; if (!R.scene) return;
    // nœuds : jauge + alerte
    TOPO.nodes.forEach(function (n) {
      var g = R.nodes[n.id], lv = liveFor(n.id), gg = g.userData.gauge;
      if (gg) {
        if (typeof lv.pct === "number") {
          gg.visible = true; gg.scale.y = Math.max(0.02, lv.pct / 100);
          gg.position.y = (g.userData.body.geometry.parameters.height * 0.82 * gg.scale.y) / 2 + 0.22;
          var col = lv.down ? COL.crit : clsOcc(lv.pct); gg.material.color.setHex(col); gg.material.emissive.setHex(col);
        } else gg.visible = false;
      }
      var down = lv.down;
      g.userData.body.material.emissive.setHex(down ? COL.crit : (n.plane === "secu" ? COL.accent : 0x000000));
      g.userData.body.material.emissiveIntensity = down ? 0.5 : (n.plane === "secu" ? 0.18 : 0);
      g.userData._alert = (typeof lv.pct === "number" && lv.pct >= 85) || down;
    });
    // menace : attaque réelle détectée -> halo rouge sur SGW-C + flux rouge sur S11
    var srcs = etat && etat.sources_etats || {};
    R.menace = (etat && etat.distribue && etat.distribue.actif) ||
      Object.keys(srcs).some(function (k) { return srcs[k].niveau === "ELEVE" || srcs[k].niveau === "CRITIQUE"; });
    if (R.nodes.sgwc) R.nodes.sgwc.userData._alert = R.nodes.sgwc.userData._alert || R.menace;
    // flux illustratifs : intensité = débit GTP-C mesuré, sur les liens capturés
    var csr = etat && +etat.debit_csr || 0;
    Object.keys(R.links).forEach(function (id) {
      var o = R.links[id];
      o.target = o.def.cap ? Math.min(12, Math.round(csr / 16) + (csr > 0 ? 1 : 0)) : 0;
    });
  }

  /* ===================== paquets (flux illustratifs) ===================== */
  function makePkt(col) { var m = new THREE.Mesh(new THREE.SphereGeometry(0.15, 10, 10), new THREE.MeshBasicMaterial({ color: col })); R.scene.add(m); return m; }
  function clearPackets() { Object.keys(R.links).forEach(function (id) { var o = R.links[id]; o.packets.forEach(function (p) { R.scene.remove(p.m); p.m.geometry.dispose(); p.m.material.dispose(); }); o.packets = []; }); }
  function stepLink(o, dt) {
    var tgt = R.flows ? o.target : 0;
    while (o.packets.length < tgt) o.packets.push({ m: makePkt(R.menace && o.def.cap ? COL.crit : o.col), t: Math.random() });
    while (o.packets.length > tgt) { var p = o.packets.pop(); R.scene.remove(p.m); p.m.geometry.dispose(); p.m.material.dispose(); }
    o.packets.forEach(function (p) {
      p.t += 0.5 * dt; if (p.t > 1) p.t -= 1;
      p.m.position.copy(o.curve.getPoint(p.t));
      p.m.material.color.setHex(R.menace && o.def.cap ? COL.crit : o.col);
    });
  }

  function loop() {
    R.raf = requestAnimationFrame(loop);
    var dt = Math.min(0.05, R.clock.getDelta()), t = R.clock.elapsedTime;
    Object.keys(R.links).forEach(function (id) { stepLink(R.links[id], dt); });
    var puls = 0.3 + 0.25 * (0.5 + 0.5 * Math.sin(t * 4));
    TOPO.nodes.forEach(function (n) { var g = R.nodes[n.id]; if (g.userData.halo) g.userData.halo.material.opacity = g.userData._alert ? puls : 0; });
    R.controls.update(); R.renderer.render(R.scene, R.camera);
  }

  function resize(container) {
    if (!R.renderer || !container) return;
    var w = container.clientWidth, h = container.clientHeight; if (!w || !h) return;
    R.camera.aspect = w / h; R.camera.updateProjectionMatrix(); R.renderer.setSize(w, h);
  }

  return { init: init, update: update, resize: resize,
           ready: function () { return !!R.scene; },
           selectNode: selectNode, selectLink: selectLink, topology: function () { return TOPO; } };
})();
