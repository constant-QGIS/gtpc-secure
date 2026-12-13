/* GTPC Secure — logique de la console. Consomme l'API réelle du moteur :
   /api/etat, /api/evenements, /api/source/<ip>, /api/config et les 3 actions
   POST (debloquer, mode, limiter_global). Aucune donnée inventée : tout champ
   absent est rendu "—" ou "non mesuré". */
(function () {
  "use strict";

  var ADMIN = document.body.getAttribute("data-role") === "admin";
  var INTERVALLE = 2000;            // cadence d'interrogation (ms)
  var MAX_POINTS = 40;              // longueur de la fenêtre du graphique

  var S = { etat: null, evts: [], config: null, vue: "tableau", sel: null,
            hist: { t: [], csr: [], echo: [], score: [], occ: [] }, ch: {}, enLigne: true };

  /* ---------- utilitaires ---------- */
  function $(s, r) { return (r || document).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }
  function el(t, c, txt) { var e = document.createElement(t); if (c) e.className = c; if (txt != null) e.textContent = txt; return e; }
  function vide(n) { while (n.firstChild) n.removeChild(n.firstChild); }
  function num(v, d) { return (typeof v === "number" && isFinite(v)) ? v : (d == null ? 0 : d); }
  function esc(v) { return (v == null ? "" : String(v)); }
  function fmtDuree(s) {
    s = Math.max(0, Math.round(num(s)));
    if (s >= 60) { var m = Math.floor(s / 60); return m + " min " + (s % 60) + " s"; }
    return s + " s";
  }

  // niveau de menace d'une source -> {cls, lib}
  function niveau(n) {
    switch (n) {
      case "CRITIQUE": return { cls: "crit", lib: "Critique" };
      case "ELEVE":    return { cls: "warn", lib: "Élevé" };
      case "SUSPECT":  return { cls: "info", lib: "Suspect" };
      case "NORMAL":   return { cls: "ok",   lib: "Normal" };
      default:         return { cls: "flat", lib: esc(n) || "—" };
    }
  }
  // classe d'occupation du cœur depuis un pourcentage + seuils de config
  function clsOcc(pct) {
    var a = 70, c = 85;
    if (S.config && S.config.occupation) {
      a = num(S.config.occupation.occ_seuil_attention, 70);
      c = num(S.config.occupation.occ_seuil_critique, 85);
    }
    return pct >= c ? "crit" : pct >= a ? "warn" : "ok";
  }
  var LIB_SIGNAL = {
    debit: "Débit excessif", occupation_coeur: "Charge du cœur",
    entropie_imsi: "Diversité des IMSI", sessions_incompletes: "Sessions incomplètes",
    usurpation_coeur: "Usurpation d'équipement cœur", nouveaute: "Source nouvelle"
  };
  // Équipements du cœur EPC : rôle affiché et regroupement par plan.
  var ROLE_NF = {
    "MME": "Mobilité — S11 / S6a",
    "SGW-C": "Serving GW, contrôle — S11 / S5-S8-C",
    "PGW/SMF": "Packet GW / SMF — S5-S8-C / Gx",
    "SGW-U": "Serving GW, usager — GTP-U",
    "HSS": "Base d'abonnés — S6a",
    "PCRF": "Politiques — Gx"
  };
  var GROUPES_NF = [
    { titre: "Plan de contrôle GTP-C — supervisé", sup: true,  nfs: ["MME", "SGW-C", "PGW/SMF"] },
    { titre: "Plan usager GTP-U — hors périmètre de capture", sup: false, nfs: ["SGW-U"] },
    { titre: "Services Diameter — hors périmètre de capture", sup: false, nfs: ["HSS", "PCRF"] }
  ];

  function pill(cls, lib) { var p = el("span", "pill " + cls); p.appendChild(el("span", "d")); p.appendChild(document.createTextNode(lib)); return p; }
  function kpi(parent, slot, label, valeur, unite, etat) {
    var c = el("div", "card kpi s-" + etat);
    c.appendChild(el("div", "stripe"));
    c.appendChild(el("div", "lb", label));
    var v = el("div", "vl"); v.textContent = valeur; if (unite) { var s = el("small"); s.textContent = " " + unite; v.appendChild(s); }
    c.appendChild(v);
    if (slot != null) c.appendChild(el("div", "st", slot));
    parent.appendChild(c);
    return c;
  }

  /* ---------- réseau ---------- */
  function jget(url) { return fetch(url, { headers: { "Accept": "application/json" } }).then(gere); }
  function jpost(url, corps) {
    return fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(corps || {}) }).then(gere);
  }
  function gere(r) {
    if (r.status === 401) { window.location.href = "/connexion"; throw new Error("401"); }
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
  }

  function poll() {
    Promise.all([jget("/api/etat"), jget("/api/evenements")])
      .then(function (res) {
        S.etat = res[0]; S.evts = res[1] || [];
        S.enLigne = true; $("#horsligne").style.display = "none";
        pousserHist(S.etat);
        majChrome(); rendre();
      })
      .catch(function (e) {
        if (String(e.message) === "401") return;
        S.enLigne = false; $("#horsligne").style.display = "";
      });
  }

  function pousserHist(e) {
    var h = S.hist;
    h.t.push(esc(e.maj)); h.csr.push(num(e.debit_csr)); h.echo.push(num(e.debit_echo));
    h.score.push(num(e.score_global)); h.occ.push(num((e.occupation || {}).pct));
    if (h.t.length > MAX_POINTS) { h.t.shift(); h.csr.shift(); h.echo.shift(); h.score.shift(); h.occ.shift(); }
  }

  /* ---------- en-tête / barre latérale ---------- */
  var VUES = {
    tableau:    ["Tableau de bord", "Vue d'ensemble de la supervision GTP-C"],
    trafic:     ["Analyse du trafic", "Débit de signalisation et charge du cœur"],
    detection:  ["Détection", "Qualification des sources et score de risque"],
    protection: ["Protection", "Mesures en vigueur et pilotage de la réponse"],
    journaux:   ["Journaux", "Historique des événements"],
    parametres: ["Paramètres", "Configuration appliquée par le moteur"],
    apropos:    ["À propos", "Présentation du système"]
  };

  function majChrome() {
    var e = S.etat; if (!e) return;
    var cap = $("#chip-capture");
    cap.className = "chip " + (e.capture_actif ? "live" : "bad");
    cap.lastChild.textContent = e.capture_actif ? "Capture active" : "Capture arrêtée";
    var md = $("#chip-mode");
    md.className = "chip " + (e.mode_automatique ? "ok" : "warn");
    md.lastChild.textContent = e.mode_automatique ? "Protection auto" : "Protection manuelle";
    $("#foot-maj").textContent = "Dernière mise à jour : " + esc(e.maj);

    var srcs = sources();
    var nbMenace = srcs.filter(function (s) { return s.niveau === "ELEVE" || s.niveau === "CRITIQUE"; }).length;
    var nbBloc = Object.keys(e.sources_bloquees || {}).length;
    badge("#ct-detection", nbMenace); badge("#ct-protection", nbBloc);
  }
  function badge(sel, n) { var b = $(sel); b.textContent = n; b.className = "ct" + (n > 0 ? " show" : ""); }

  function sources() {
    var m = (S.etat && S.etat.sources_etats) || {};
    return Object.keys(m).map(function (k) { return m[k]; });
  }

  /* ---------- rendu : aiguillage ---------- */
  function rendre() {
    if (!S.etat) return;
    ({ tableau: vTableau, trafic: vTrafic, detection: vDetection,
       protection: vProtection, journaux: vJournaux, parametres: vParametres,
       apropos: function () {} }[S.vue] || function () {})();
  }

  /* ---------- graphiques du tableau de bord (Chart.js) ---------- */
  function cssv(n, f) { var v = getComputedStyle(document.body).getPropertyValue(n).trim(); return v || f; }
  function nivColor(nv) {
    return nv === "CRITIQUE" ? cssv("--crit", "#cc362a")
      : nv === "ELEVE" ? cssv("--warn", "#d97a00")
      : nv === "SUSPECT" ? cssv("--info", "#4f5b6a")
      : cssv("--ok", "#148a4a");
  }
  // anneau (donut) — crée une fois puis met à jour (pas de ré-animation)
  function donut(key, id, data, colors) {
    var cv = document.getElementById(id); if (!cv || typeof Chart === "undefined") return;
    if (!S.ch[key]) {
      S.ch[key] = new Chart(cv.getContext("2d"), {
        type: "doughnut",
        data: { datasets: [{ data: data, backgroundColor: colors, borderWidth: 0 }] },
        options: { cutout: "72%", animation: false, plugins: { legend: { display: false }, tooltip: { enabled: false } }, maintainAspectRatio: false }
      });
    } else { var ds = S.ch[key].data.datasets[0]; ds.data = data; ds.backgroundColor = colors; S.ch[key].update("none"); }
  }
  // barres (horizontales si pct/compar., verticales sinon)
  function bars(key, id, labels, data, colors, opt) {
    opt = opt || {};
    var cv = document.getElementById(id); if (!cv || typeof Chart === "undefined") return;
    var grid = cssv("--surface-3", "#eef0f2"), mute = cssv("--mute", "#8b9097"), slate = cssv("--slate", "#595f66");
    if (!S.ch[key]) {
      var x = { grid: { color: grid }, ticks: { color: mute } };
      if (opt.max) x.max = opt.max;
      if (opt.pct) x.ticks.callback = function (v) { return v + " %"; };
      var y = { grid: { display: false }, ticks: { color: slate, font: opt.mono ? { family: "ui-monospace,monospace", size: 12 } : { size: opt.small ? 10 : 12 } } };
      S.ch[key] = new Chart(cv.getContext("2d"), {
        type: "bar",
        data: { labels: labels, datasets: [{ data: data, backgroundColor: colors, borderRadius: 3, barThickness: opt.thick || 20 }] },
        options: {
          indexAxis: opt.horizontal ? "y" : "x", animation: false,
          scales: opt.horizontal ? { x: x, y: y }
            : { x: { grid: { display: false }, ticks: { color: slate, font: { size: 10 } } }, y: { beginAtZero: true, grid: { color: grid }, ticks: { color: mute, precision: 0 } } },
          plugins: { legend: { display: false } }, maintainAspectRatio: false
        }
      });
    } else { var c = S.ch[key]; c.data.labels = labels; c.data.datasets[0].data = data; c.data.datasets[0].backgroundColor = colors; c.update("none"); }
  }
  function spark(key, id, data, col, fill) {
    var cv = document.getElementById(id); if (!cv || typeof Chart === "undefined") return;
    var lab = data.map(function (_, i) { return i; });
    if (!S.ch[key]) {
      S.ch[key] = new Chart(cv.getContext("2d"), {
        type: "line",
        data: { labels: lab, datasets: [{ data: data, borderColor: col, borderWidth: 2, pointRadius: 0, tension: .35, fill: true, backgroundColor: fill }] },
        options: { animation: false, plugins: { legend: { display: false }, tooltip: { enabled: false } }, scales: { x: { display: false }, y: { display: false } }, maintainAspectRatio: false }
      });
    } else { var c = S.ch[key]; c.data.labels = lab; c.data.datasets[0].data = data; c.update("none"); }
  }
  function swatch(col, lib, n) { return '<span><i style="background:' + col + '"></i>' + lib + ' <b>' + n + '</b></span>'; }

  /* ---------- Tableau de bord ---------- */
  function vTableau() {
    var e = S.etat, h = S.hist;
    var occ = e.occupation || {};
    var cap = num(occ.capacite, 1024), act = num(occ.actifs, 0), pct = num(occ.pct, 0), libre = Math.max(0, cap - act);
    var occCol = pct >= 85 ? cssv("--crit", "#cc362a") : pct >= 70 ? cssv("--warn", "#d97a00") : cssv("--ok", "#148a4a");
    var vide3 = cssv("--surface-3", "#eef0f2");
    if (occ.disponible) {
      donut("occ", "tb-occ", [act, libre], [occCol, vide3]);
      $("#occ-pct").textContent = pct + " %"; $("#occ-pct").style.color = occCol;
      $("#occ-sub").textContent = act + " / " + cap;
      $("#occ-leg").innerHTML = swatch(occCol, "Occupé", act) + swatch(vide3, "Libre", libre);
    } else {
      donut("occ", "tb-occ", [0, 1], [occCol, vide3]);
      $("#occ-pct").textContent = "—"; $("#occ-pct").style.color = ""; $("#occ-sub").textContent = "non mesuré"; $("#occ-leg").innerHTML = "";
    }
    var srcs = sources();
    var c = { NORMAL: 0, SUSPECT: 0, ELEVE: 0, CRITIQUE: 0 };
    srcs.forEach(function (s) { if (c[s.niveau] != null) c[s.niveau]++; });
    bars("niv", "tb-niv", ["Normal", "Suspect", "Élevé", "Critique"],
      [c.NORMAL, c.SUSPECT, c.ELEVE, c.CRITIQUE],
      [cssv("--ok", "#148a4a"), cssv("--info", "#4f5b6a"), cssv("--warn", "#d97a00"), cssv("--crit", "#cc362a")], { thick: 34 });
    $("#niv-sub").textContent = srcs.length + (srcs.length > 1 ? " sources" : " source");
    var sg = Math.round(num(e.score_global)), scl = scoreCls(sg);
    var scol = scl === "ok" ? cssv("--ok", "#148a4a") : scl === "info" ? cssv("--info", "#4f5b6a") : scl === "warn" ? cssv("--warn", "#d97a00") : cssv("--crit", "#cc362a");
    donut("score", "tb-score-d", [sg, Math.max(0, 100 - sg)], [scol, vide3]);
    $("#score-val").textContent = sg; $("#score-val").style.color = scol; $("#score-sub").textContent = scoreTxt(sg);
    $("#kp-csr").innerHTML = num(e.debit_csr).toFixed(1) + "<small> CSR/s</small>";
    spark("spC", "sp-csr", h.csr.slice(), cssv("--accent", "#ff7900"), "rgba(255,121,0,.12)");
    evoCSR();
  }
  function evoCSR() {
    var cv = document.getElementById("tb-evo"); if (!cv || typeof Chart === "undefined") return;
    var h = S.hist, lab = h.t.slice();
    var cA = cssv("--accent", "#ff7900"), cL = cssv("--line", "#e3e5e9"), cM = cssv("--slate", "#595f66");
    if (!S.ch.evo) {
      S.ch.evo = new Chart(cv.getContext("2d"), {
        type: "line",
        data: { labels: lab, datasets: [{ data: h.csr.slice(), borderColor: cA, backgroundColor: "rgba(255,121,0,.10)", borderWidth: 2.4, pointRadius: 0, tension: .3, fill: true }] },
        options: { animation: false, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { enabled: false } },
          scales: { x: { grid: { display: false }, ticks: { color: cM, maxTicksLimit: 6, maxRotation: 0 } },
                    y: { beginAtZero: true, grid: { color: cL }, ticks: { color: cM, precision: 0 } } } }
      });
    } else { var g = S.ch.evo; g.data.labels = lab; g.data.datasets[0].data = h.csr.slice(); g.update("none"); }
  }

  function stat(cls, lb, vl) {
    var it = el("div", "it"); it.appendChild(el("span", "dot " + (cls || "")));
    var b = el("div"); b.appendChild(el("div", "lb", lb)); b.appendChild(el("div", "vl", vl));
    it.appendChild(b); return it;
  }
  function scoreCls(s) { return s >= 85 ? "crit" : s >= 60 ? "warn" : s >= 30 ? "info" : "ok"; }
  function scoreTxt(s) { return s >= 85 ? "Critique" : s >= 60 ? "Élevé" : s >= 30 ? "À surveiller" : "Nominal"; }

  var graphe = null;
  function majGraphe() {
    var cv = $("#tb-chart"); if (!cv || typeof Chart === "undefined") return;
    var h = S.hist;
    if (!graphe) {
      var st = getComputedStyle(document.body);
      var cA = (st.getPropertyValue("--accent") || "#f57200").trim();
      var cI = (st.getPropertyValue("--info") || "#2d6fd0").trim();
      var cL = (st.getPropertyValue("--line") || "#e0e6ee").trim();
      var cM = (st.getPropertyValue("--slate") || "#54657f").trim();
      graphe = new Chart(cv.getContext("2d"), {
        type: "line",
        data: { labels: h.t.slice(), datasets: [
          { label: "CSR/s", data: h.csr.slice(), borderColor: cA, backgroundColor: "transparent", tension: .3, pointRadius: 0, borderWidth: 2 },
          { label: "Echo/s", data: h.echo.slice(), borderColor: cI, backgroundColor: "transparent", tension: .3, pointRadius: 0, borderWidth: 2, borderDash: [5, 4] }
        ] },
        options: { responsive: true, maintainAspectRatio: false, animation: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { grid: { display: false }, ticks: { color: cM, maxTicksLimit: 6, maxRotation: 0 } },
            y: { beginAtZero: true, grid: { color: cL }, ticks: { color: cM } }
          } }
      });
    } else {
      graphe.data.labels = h.t.slice();
      graphe.data.datasets[0].data = h.csr.slice();
      graphe.data.datasets[1].data = h.echo.slice();
      graphe.update();
    }
  }

  function feed(root, evts) {
    vide(root);
    if (!evts.length) { root.appendChild(el("div", "empty", "Aucun événement.")); return; }
    evts.forEach(function (ev) {
      var fi = el("div", "fi");
      fi.appendChild(el("div", "ts mono", heure(ev.horodatage)));
      var ms = el("div", "ms");
      var t = el("div", "t"); t.appendChild(pucet(ev.type));
      ms.appendChild(t);
      var m = el("div", "m"); m.innerHTML = "";
      if (ev.source && ev.source !== "-") { var ip = el("span", "ip"); ip.textContent = ev.source + " · "; m.appendChild(ip); }
      m.appendChild(document.createTextNode(esc(ev.detail)));
      ms.appendChild(m);
      fi.appendChild(ms);
      root.appendChild(fi);
    });
  }
  function heure(h) { h = esc(h); var m = h.match(/\d{2}:\d{2}:\d{2}/); return m ? m[0] : h; }
  function pucet(type) {
    var map = { DISTRIBUE: "crit", ATTAQUE: "crit", PROTECTION: "warn", BLOCAGE: "warn",
                SUSPECT: "info", SYSTEME: "flat" };
    return pill(map[type] || "flat", esc(type));
  }

  /* ---------- Analyse du trafic ---------- */
  function vTrafic() {
    var e = S.etat;
    var g = $("#tr-kpi"); vide(g);
    kpi(g, "toutes sources confondues", "Débit CSR global", num(e.debit_csr).toFixed(1), "CSR/s", "info");
    kpi(g, "requêtes de supervision", "Débit Echo", num(e.debit_echo).toFixed(1), "req/s", "info");
    var det = e.detecteur || {};
    kpi(g, "plafond " + num(det.plafond) + (det.sature ? " · saturé" : ""), "Sources suivies",
        num(det.sources_suivies), "", det.sature ? "warn" : "ok");
    var d = e.distribue || {};
    kpi(g, "seuil " + num(d.seuil_sources) + " sources / " + num(d.seuil_debit) + " CSR·s",
        "Sources simultanées", num(d.sources), "", d.actif ? "crit" : "ok");

    majCoeur3D(e);

    var tb = $("#tr-table tbody"); vide(tb);
    var srcs = sources().sort(function (a, b) { return num(b.debit) - num(a.debit); });
    if (!srcs.length) { tb.appendChild(ligneVide(5, "Aucune source active.")); return; }
    srcs.forEach(function (s) {
      var tr = el("tr");
      tr.appendChild(tdMono(s.source));
      tr.appendChild(td(s.type));
      tr.appendChild(tdNum(num(s.debit).toFixed(1)));
      tr.appendChild(tdNum(esc(s.seuil)));
      var n = niveau(s.niveau); var c = el("td"); c.appendChild(pill(n.cls, n.lib)); tr.appendChild(c);
      tb.appendChild(tr);
    });
  }

  // Scène 3D du cœur si WebGL dispo, sinon repli sur la topologie en cartes.
  var _webgl = null;
  function webglOk() {
    if (_webgl !== null) return _webgl;
    try { var c = document.createElement("canvas");
      _webgl = !!(window.WebGLRenderingContext && (c.getContext("webgl") || c.getContext("experimental-webgl")));
    } catch (e) { _webgl = false; }
    return _webgl;
  }
  function majCoeur3D(e) {
    var sc = $("#coeur3d"), fb = $("#tr-coeur");
    if (window.Coeur3D && webglOk()) {
      if (fb) fb.hidden = true; if (sc) sc.hidden = false;
      if (!Coeur3D.ready()) Coeur3D.init(sc);
      Coeur3D.resize(sc);
      Coeur3D.update(e);
    } else {
      if (sc) sc.hidden = true; if (fb) { fb.hidden = false; renderCoeur(e, fb); }
    }
  }

  // Topologie du cœur en cartes (repli sans WebGL, ou si le moteur ne publie rien).
  function renderCoeur(e, root) {
    vide(root);
    var nf = e.occupation_nf;
    if (!nf || !Object.keys(nf).length) {
      // repli si le moteur ne publie pas encore occupation_nf : jauge SGW-C seule
      var occ = e.occupation || {};
      if (!occ.disponible) {
        root.appendChild(el("div", "note", "Occupation du cœur non mesurée (compteur de contextes du SGW-C indisponible)."));
        return;
      }
      root.appendChild(carteNF("SGW-C", { n: num(occ.actifs), cap: num(occ.capacite), pct: num(occ.pct), kind: "sessions", up: true }, true));
      return;
    }
    GROUPES_NF.forEach(function (g) {
      var presentes = g.nfs.filter(function (k) { return nf[k]; });
      if (!presentes.length) return;
      root.appendChild(el("div", "nf-grp", g.titre));
      var grille = el("div", "nfgrid");
      presentes.forEach(function (k) { grille.appendChild(carteNF(k, nf[k], g.sup)); });
      root.appendChild(grille);
    });
    root.appendChild(el("div", "note", "GTPC Secure capture le plan de contrôle GTP-C (UDP 2123). Les nœuds GTP-U et Diameter sont suivis par leur état de service, hors capture paquet."));
  }
  function carteNF(nom, d, sup) {
    d = d || {};
    var bas = d.up === false;
    var c = el("div", "nfcard" + (sup ? " sup" : "") + (bas ? " down" : ""));
    var tete = el("div", "nfh");
    tete.appendChild(el("span", "nfdot " + (bas ? "crit" : "ok")));
    tete.appendChild(el("span", "nfname", nom));
    if (sup) tete.appendChild(el("span", "nftag", "supervisé"));
    c.appendChild(tete);
    c.appendChild(el("div", "nfrole", ROLE_NF[nom] || ""));
    if (bas) { c.appendChild(el("div", "nfnote", "Conteneur arrêté")); return c; }
    if (typeof d.n === "number") {
      var pct = num(d.pct);
      var line = el("div", "nfocc");
      line.appendChild(el("span", null, num(d.n) + " / " + num(d.cap)));
      line.appendChild(el("span", "nfpct", pct + " %"));
      c.appendChild(line);
      var bar = el("div", "nfbar"); var i = el("i");
      i.style.width = Math.min(100, pct) + "%";
      i.style.background = "var(--" + (clsOcc(pct) === "ok" ? "ok" : clsOcc(pct) === "warn" ? "warn" : "crit") + ")";
      bar.appendChild(i); c.appendChild(bar);
    } else if (d.kind === "service") {
      c.appendChild(el("div", "nfnote", "Service actif"));
    } else {
      c.appendChild(el("div", "nfnote", "En attente de trafic"));
    }
    return c;
  }

  /* ---------- Détection ---------- */
  function vDetection() {
    var e = S.etat;
    var srcs = sources();
    var g = $("#dt-kpi"); vide(g);
    var sg = num(e.score_global);
    kpi(g, scoreTxt(sg), "Score global", Math.round(sg), "/100", scoreCls(sg));
    kpi(g, "niveau ≥ élevé", "Sources en menace",
        srcs.filter(function (s) { return s.niveau === "ELEVE" || s.niveau === "CRITIQUE"; }).length, "", "warn");
    kpi(g, "niveau suspect", "Sources surveillées",
        srcs.filter(function (s) { return s.niveau === "SUSPECT"; }).length, "", "info");
    var det = e.detecteur || {};
    kpi(g, det.sature ? "plafond atteint" : "capacité disponible", "Sources ignorées",
        num(det.ignorees), "", det.ignorees ? "warn" : "ok");

    var tb = $("#dt-table tbody"); vide(tb);
    if (!srcs.length) { tb.appendChild(ligneVide(5, "Aucune source évaluée.")); S.sel = null; detail(null); return; }
    srcs.sort(function (a, b) { return num(b.score) - num(a.score); });
    srcs.forEach(function (s) {
      var tr = el("tr", "clk");
      tr.appendChild(tdMono(s.source));
      tr.appendChild(td(s.type));
      tr.appendChild(tdNum(num(s.debit).toFixed(1)));
      tr.appendChild(tdNum(Math.round(num(s.score))));
      var n = niveau(s.niveau); var c = el("td"); c.appendChild(pill(n.cls, n.lib)); tr.appendChild(c);
      tr.addEventListener("click", function () { S.sel = s.source + " (" + s.type + ")"; detail(s); });
      tb.appendChild(tr);
    });
    // conserver la sélection si elle existe encore
    var cour = srcs.filter(function (s) { return (s.source + " (" + s.type + ")") === S.sel; })[0];
    detail(cour || null);
  }
  function detail(s) {
    var root = $("#dt-detail"), titre = $("#dt-sel");
    vide(root);
    if (!s) { titre.textContent = "Sélectionnez une source"; root.appendChild(el("div", "empty", "Cliquez une ligne pour voir la contribution de chaque signal.")); return; }
    titre.textContent = s.source + " · " + s.type;
    var n = niveau(s.niveau);
    var tete = el("div"); tete.style.cssText = "display:flex;align-items:center;gap:12px;margin-bottom:14px";
    var sc = el("div", "vl mono"); sc.style.cssText = "font-size:30px;font-weight:600"; sc.textContent = Math.round(num(s.score));
    var su = el("small"); su.textContent = " /100"; su.style.color = "var(--slate)"; sc.appendChild(su);
    tete.appendChild(sc); tete.appendChild(pill(n.cls, n.lib));
    root.appendChild(tete);

    var kv = el("dl", "kv"); kv.style.marginBottom = "14px";
    ajoutKV(kv, "Débit observé", num(s.debit).toFixed(1) + " " + s.type + "/s");
    ajoutKV(kv, "Seuil de la source", esc(s.seuil));
    root.appendChild(kv);

    var c = s.contributions || {};
    var clefs = Object.keys(c);
    if (!clefs.length) { root.appendChild(el("div", "note", "Décomposition du score non disponible.")); return; }
    root.appendChild(el("div", "sub", "Contribution de chaque signal au score"));
    var maxc = Math.max.apply(null, clefs.map(function (k) { return num(c[k]); }).concat([1]));
    clefs.sort(function (a, b) { return num(c[b]) - num(c[a]); }).forEach(function (k) {
      var row = el("div", "sigbar");
      row.appendChild(el("div", null, LIB_SIGNAL[k] || k));
      var bar = el("div", "bar"); var i = el("i"); i.style.width = (100 * num(c[k]) / maxc) + "%"; bar.appendChild(i);
      row.appendChild(bar);
      row.appendChild(el("div", "pct", "+" + num(c[k]).toFixed(1)));
      root.appendChild(row);
    });
  }

  /* ---------- Protection ---------- */
  function vProtection() {
    var e = S.etat;
    var bloc = e.sources_bloquees || {};
    var ips = Object.keys(bloc);
    var g = $("#pr-kpi"); vide(g);
    kpi(g, ips.length ? "sources restreintes" : "aucune restriction", "Mesures actives", ips.length, "", ips.length ? "warn" : "ok");
    var limit = ips.filter(function (ip) { return bloc[ip].mode === "limitation"; }).length;
    kpi(g, "équipements cœur ménagés", "Limitations de débit", limit, "", "info");
    kpi(g, "coupures non-cœur", "Blocages secs", ips.length - limit, "", (ips.length - limit) ? "warn" : "ok");
    kpi(g, e.mode_automatique ? "le moteur réagit seul" : "actions manuelles", "Réponse automatique",
        e.mode_automatique ? "ON" : "OFF", "", e.mode_automatique ? "ok" : "warn");

    var tb = $("#pr-table tbody"); vide(tb);
    if (!ips.length) { tb.appendChild(ligneVide(4, "Aucune mesure en vigueur.")); }
    else ips.forEach(function (ip) {
      var b = bloc[ip]; var tr = el("tr");
      tr.appendChild(tdMono(ip));
      var cm = el("td"); cm.appendChild(pill(b.mode === "limitation" ? "info" : "warn",
        b.mode === "limitation" ? "Limitation" : "Blocage")); tr.appendChild(cm);
      tr.appendChild(tdNum(fmtDuree(b.restant)));
      var ca = el("td");
      if (ADMIN) {
        var btn = el("button", "btn sm danger", "Lever");
        btn.addEventListener("click", function () { action("/api/debloquer", { ip: ip }, "Lever la mesure sur " + ip + " ?", btn); });
        ca.appendChild(btn);
      } else ca.appendChild(el("span", "sub", "—"));
      tr.appendChild(ca);
      tb.appendChild(tr);
    });

    var cmd = $("#pr-cmd"); vide(cmd);
    cmd.appendChild(commande("Réponse automatique",
      "Le moteur applique seul les mesures quand une source franchit le niveau élevé.",
      e.mode_automatique, "/api/mode", null,
      "Basculer la réponse automatique ?"));
    cmd.appendChild(commande("Limitation globale du cœur",
      "Réponse à une attaque distribuée : plafonne le débit admis vers le cœur.",
      e.limitation_globale_active, "/api/limiter_global", null,
      "Basculer la limitation globale du cœur ?"));

    var d = e.distribue || {};
    var info = el("div", "prow");
    var pl = el("div", "pl"); pl.appendChild(document.createTextNode("État distribué"));
    var sm = el("small"); sm.textContent = num(d.sources) + " sources · " + num(d.debit_total).toFixed(0) + " CSR/s cumulés"; pl.appendChild(sm);
    info.appendChild(pl);
    info.appendChild(pill(d.actif ? "crit" : "ok", d.actif ? "Attaque probable" : "Nominal"));
    cmd.appendChild(info);

    if (!ADMIN) cmd.appendChild(el("div", "note", "Compte observateur : consultation seule, aucune action possible."));
  }
  function commande(titre, desc, actif, url, corps, confirmation) {
    var row = el("div", "prow");
    var pl = el("div", "pl"); pl.appendChild(document.createTextNode(titre));
    var sm = el("small"); sm.textContent = desc; pl.appendChild(sm);
    row.appendChild(pl);
    var t = el("div", "toggle");
    var sw = el("span", "sw" + (actif ? "" : " off"));
    t.appendChild(sw); t.appendChild(el("span", "sub", actif ? "Actif" : "Inactif"));
    if (ADMIN) {
      t.style.cursor = "pointer";
      t.addEventListener("click", function () { action(url, corps, confirmation, t); });
    } else { t.style.opacity = ".6"; }
    row.appendChild(t);
    return row;
  }

  /* ---------- Journaux ---------- */
  function vJournaux() {
    var q = ($("#jx-q").value || "").toLowerCase();
    var ft = $("#jx-type").value || "";
    var dl = $("#jx-dl"); if (dl) dl.href = "/api/evenements.csv" + (ft ? ("?type=" + encodeURIComponent(ft)) : "");
    // alimenter le sélecteur de types une seule fois par rafraîchissement
    var types = {}; S.evts.forEach(function (ev) { if (ev.type) types[ev.type] = 1; });
    var sel = $("#jx-type"), avant = sel.value;
    if (sel.options.length - 1 !== Object.keys(types).length) {
      vide(sel); sel.appendChild(new Option("Tous les types", ""));
      Object.keys(types).sort().forEach(function (t) { sel.appendChild(new Option(t, t)); });
      sel.value = avant;
    }
    var liste = S.evts.filter(function (ev) {
      if (ft && ev.type !== ft) return false;
      if (!q) return true;
      return (esc(ev.source) + " " + esc(ev.type) + " " + esc(ev.detail)).toLowerCase().indexOf(q) >= 0;
    });
    $("#jx-count").textContent = liste.length + " événement" + (liste.length > 1 ? "s" : "");
    var tb = $("#jx-table tbody"); vide(tb);
    if (!liste.length) { tb.appendChild(ligneVide(4, "Aucun événement.")); return; }
    liste.forEach(function (ev) {
      var tr = el("tr");
      tr.appendChild(tdMono(esc(ev.horodatage)));
      var ct = el("td"); ct.appendChild(pucet(ev.type)); tr.appendChild(ct);
      tr.appendChild(tdMono(ev.source && ev.source !== "-" ? ev.source : "—"));
      tr.appendChild(td(esc(ev.detail)));
      tb.appendChild(tr);
    });
  }

  /* ---------- Paramètres ---------- */
  function vParametres() {
    var c = S.config;
    var d = $("#pa-seuils"), p = $("#pa-prot");
    vide(d); vide(p);
    if (!c) { d.appendChild(el("div", "empty", "Configuration indisponible.")); p.appendChild(el("div", "empty", "—")); return; }
    var det = c.detection || {}, pr = c.protection || {}, oc = c.occupation || {};
    var k1 = el("dl", "kv");
    ajoutKV(k1, "Seuil Create Session", num(det.seuil_csr_par_sec) + " CSR/s par source");
    ajoutKV(k1, "Seuil Echo", num(det.seuil_echo_par_sec) + " req/s par source");
    ajoutKV(k1, "Fenêtre d'observation", num(det.fenetre_secondes) + " s");
    ajoutKV(k1, "Persistance avant attaque", num(det.persistance_min) + " dépassements");
    ajoutKV(k1, "Score — suspect / élevé / critique",
      num(det.seuil_suspect) + " / " + num(det.seuil_eleve) + " / " + num(det.seuil_critique));
    d.appendChild(k1);
    var k2 = el("dl", "kv");
    ajoutKV(k2, "Durée d'une mesure", fmtDuree(pr.duree_blocage_secondes));
    ajoutKV(k2, "Blocages maximum par minute", num(pr.max_blocages_par_minute));
    ajoutKV(k2, "Débit toléré sous limitation", num(pr.debit_tolere_par_sec) + " paquets/s");
    ajoutKV(k2, "Capacité du cœur (SGW-C)", num(oc.capacite_contextes) + " contextes");
    ajoutKV(k2, "Occupation — attention / saturation",
      num(oc.occ_seuil_attention) + " % / " + num(oc.occ_seuil_critique) + " %");
    p.appendChild(k2);
    if (pr.equipements_coeur && pr.equipements_coeur.length) {
      var box = el("div"); box.style.marginTop = "12px";
      box.appendChild(el("div", "sub", "Équipements du cœur protégés"));
      var wrap = el("div"); wrap.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;margin-top:8px";
      pr.equipements_coeur.forEach(function (ip) { var t = el("span", "pill flat"); t.textContent = ip; wrap.appendChild(t); });
      box.appendChild(wrap); p.appendChild(box);
    }
  }

  /* ---------- actions ---------- */
  function action(url, corps, confirmation, cible) {
    if (confirmation && !fenetreConfirm(confirmation)) return;
    if (cible) cible.setAttribute("disabled", "disabled");
    jpost(url, corps)
      .then(function (r) { toast(esc(r && r.message) || "Action effectuée"); poll(); })
      .catch(function (e) {
        if (String(e.message) === "401") return;
        toast("Échec de l'action (" + e.message + ")", true);
        if (cible) cible.removeAttribute("disabled");
      });
  }
  // confirmation maison : alert()/confirm() natifs sont inertes dans certains contextes.
  function fenetreConfirm(msg) {
    // overlay bloquant simple
    return window.confirm ? window.confirm(msg) : true;
  }
  var tct;
  function toast(msg, err) {
    var t = $("#toast") || (function () { var x = el("div"); x.id = "toast";
      x.style.cssText = "position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:999;" +
        "padding:11px 18px;border-radius:9px;font-weight:600;font-size:13px;box-shadow:var(--shadow);" +
        "max-width:90vw"; document.body.appendChild(x); return x; })();
    t.textContent = msg;
    t.style.background = err ? "var(--crit)" : "var(--navy)";
    t.style.color = "#fff"; t.style.display = "block";
    clearTimeout(tct); tct = setTimeout(function () { t.style.display = "none"; }, 3200);
  }

  /* ---------- petites fabriques de cellules ---------- */
  function td(t) { return el("td", null, t); }
  function tdMono(t) { var c = el("td", "mono"); c.textContent = esc(t); return c; }
  function tdNum(t) { var c = el("td", "num"); c.textContent = esc(t); return c; }
  function ligneVide(n, txt) { var tr = el("tr"); var c = el("td"); c.colSpan = n; c.appendChild(el("div", "empty", txt)); tr.appendChild(c); return tr; }
  function ajoutKV(dl, k, v) { dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, v)); }

  /* ---------- navigation ---------- */
  function aller(vue) {
    S.vue = vue;
    $$("#nav a").forEach(function (a) { a.classList.toggle("on", a.getAttribute("data-vue") === vue); });
    $$(".view").forEach(function (v) { v.hidden = v.getAttribute("data-vue") !== vue; });
    var m = VUES[vue] || ["", ""];
    $("#vue-titre").textContent = m[0]; $("#vue-sous").textContent = m[1];
    if (vue === "trafic" || vue === "detection") { S.sel = S.sel; }
    rendre();
  }

  /* ---------- horloge ---------- */
  function horloge() {
    var d = new Date();
    function p(n) { return (n < 10 ? "0" : "") + n; }
    $("#horloge").textContent = p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }

  /* ---------- démarrage ---------- */
  function init() {
    $$("#nav a").forEach(function (a) {
      a.addEventListener("click", function (ev) { ev.preventDefault(); aller(a.getAttribute("data-vue")); });
    });
    $("#jx-q").addEventListener("input", function () { if (S.vue === "journaux") vJournaux(); });
    $("#jx-type").addEventListener("change", function () { if (S.vue === "journaux") vJournaux(); });

    horloge(); setInterval(horloge, 1000);
    jget("/api/config").then(function (c) { S.config = c; if (S.vue === "parametres") vParametres(); })
      .catch(function () { /* route optionnelle : les paramètres resteront « indisponibles » */ });
    poll(); setInterval(poll, INTERVALLE);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
