// GTPC Secure — provisionnement d'abonnés de test (mongosh). v2 (corrections revue).
// CLONE la structure d'un abonné RÉELLEMENT présent (findOne) au lieu de coder le schéma en dur,
// pour garantir la compatibilité avec cette version du déploiement. N'ÉCRASE AUCUN abonné.
// Rapporte crees / ignores / erreurs (pas seulement le total).
//
// K/OPc : repris du modèle (donc identiques). Justifié ICI car les CSR sont injectés
// directement sur S11 (SGW-C) SANS authentification MME/HSS : K/OPc ne sont jamais exercés.
// C'est une simplification de LABO, pas une pratique de gestion d'identités.
const N = Number(process.env.N || 5000);
const PREFIX = "0010100", BASE = Number(process.env.IMSI_BASE || 10000000);
const sub = db.getSiblingDB("open5gs").subscribers;

const modele = sub.findOne({});
if (!modele) { print("ERREUR: aucun abonne modele dans la collection subscribers"); quit(1); }
// champs obligatoires attendus (controle de structure du modele)
for (const champ of ["imsi", "security", "slice", "ambr"]) {
  if (!(champ in modele)) { print("ERREUR: champ obligatoire absent du modele: " + champ); quit(1); }
}

let crees = 0, ignores = 0, erreurs = 0;
for (let i = 0; i < N; i++) {
  const imsi = PREFIX + String(BASE + i).padStart(8, "0");   // 15 chiffres
  if (sub.findOne({imsi})) { ignores++; continue; }
  const doc = JSON.parse(JSON.stringify(modele));            // clone profond du modele reel
  delete doc._id;                                            // Mongo genere un nouvel _id
  if (Array.isArray(doc.slice)) doc.slice.forEach(s => {
    delete s._id; if (Array.isArray(s.session)) s.session.forEach(se => delete se._id);
  });
  doc.imsi = imsi;
  try { sub.insertOne(doc); crees++; } catch (e) { erreurs++; }
}
print("modele_champs=" + Object.keys(modele).sort().join(","));   // structure reelle clonee (controle schema)
print("modele_imsi=" + modele.imsi + " crees=" + crees + " ignores=" + ignores +
      " erreurs=" + erreurs + " total=" + sub.countDocuments({}));
