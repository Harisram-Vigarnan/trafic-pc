'use strict';
{
const $ = i => document.getElementById(i);
const jeton = document.querySelector('meta[name=jeton]').content;
// Tout ce qui vient du réseau (noms de sites, de programmes, réponses de l'IA) est échappé avant l'affichage.
const h = s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const nb = (v, d) => v.toLocaleString('fr-FR', {maximumFractionDigits: d});
const taille = o => o >= 1e9 ? nb(o / 1e9, 2) + ' Go' : o >= 999500 ? nb(o / 1e6, o < 1e7 ? 1 : 0) + ' Mo' : nb(Math.ceil(o / 1e3), 0) + ' Ko';
const heure = t => new Date(t * 1000).toLocaleTimeString('fr-FR', {hour: '2-digit', minute: '2-digit'}).replace(':', ' h ');
const TOUT = 'Tout', AUTRES = 'Autres';
let S = null, sel = TOUT, faits = false, coches = new Set(), vus = new Set(), occupe = false;

async function api(chemin, corps) {
  const r = await fetch(chemin, corps ? {method: 'POST', headers: {'X-Jeton': jeton}, body: JSON.stringify(corps)} : {headers: {'X-Jeton': jeton}});
  if (!r.ok) throw new Error(r.status);
  return r.json();
}
// N'écrit que ce qui a changé et rend le focus au bouton utilisé.
function mettre(el, html) {
  if (el._h === html) return;
  const k = el.contains(document.activeElement) && document.activeElement.dataset.k;
  el._h = html; el.innerHTML = html;
  if (k) [...el.querySelectorAll('[data-k]')].find(e => e.dataset.k === k)?.focus();
}
const phrase = s => s.split(/(?<=\.) /)[0];
const vol = f => f.recu + f.envoye;
const parApp = l => { const t = new Map(); for (const d of l) t.set(d.app, (t.get(d.app) || 0) + (d.v ?? vol(d))); return t; };
const suspecte = a => S.alertes.some(x => x.app === a);

// Les plus gros flux d'abord. Un programme suspect n'est jamais rangé dans « Autres ».
function reduire(cle, max) {
  const t = new Map(), rouge = new Set();
  for (const f of S.flux) { t.set(f[cle], (t.get(f[cle]) || 0) + vol(f)); if (f.suspect) rouge.add(f[cle]); }
  const noms = [...t.keys()].sort((a, b) => t.get(b) - t.get(a));
  if (noms.length <= max) return new Set(noms);
  return new Set([...noms.filter(n => rouge.has(n)), ...noms.filter(n => !rouge.has(n)).slice(0, Math.max(2, max - 1 - rouge.size))]);
}
function vue() {
  const A = reduire('app', 7), B = reduire('service', 8), m = new Map();
  for (const f of S.flux) {
    const a = A.has(f.app) ? f.app : AUTRES, s = B.has(f.service) ? f.service : AUTRES, k = a + '\n' + s;
    const x = m.get(k) || {app: a, service: s, v: 0, suspect: false};
    x.v += vol(f); x.suspect ||= f.suspect; m.set(k, x);
  }
  return [...m.values()];
}
const couper = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;

function flow() {
  const s = $('flow'), D = vue(), W = s.clientWidth;
  if (!D.length || !W) { s.setAttribute('height', 0); mettre(s, ''); return; }
  const petit = W < 520, l = petit ? 116 : 160, r = petit ? 122 : 170, n = petit ? 14 : 19;
  const total = D.reduce((x, d) => x + d.v, 0), k = 250 / total;
  const noms = c => { const t = new Map(); for (const d of D) t.set(d[c], (t.get(d[c]) || 0) + d.v); return t; };
  const TA = noms('app'), TB = noms('service');
  const ordre = t => [...t.keys()].sort((a, b) => (a === AUTRES) - (b === AUTRES) || t.get(b) - t.get(a));
  const apps = ordre(TA);
  // Chaque service se place en face des applications qui l'utilisent, pour limiter les croisements.
  const poids = x => { let p = 0, q = 0; for (const d of D) if (d.service === x) { p += d.v * apps.indexOf(d.app); q += d.v; } return p / q; };
  const svc = [...TB.keys()].sort((a, b) => poids(a) - poids(b) || TB.get(b) - TB.get(a));
  const place = (ns, t) => { let y = 6; const o = {}; for (const x of ns) { const v = t.get(x), e = Math.max(3, v * k), c = Math.max(e, 40); o[x] = {y: y + (c - e) / 2, e, v, off: 0}; y += c + 12; } return [o, y]; };
  const [A, ya] = place(apps, TA), [B, yb] = place(svc, TB);
  s.setAttribute('height', Math.max(ya, yb));
  const x1 = l, x2 = W - r, m = (x1 + x2) / 2; let g = '';
  D.sort((a, b) => apps.indexOf(a.app) - apps.indexOf(b.app) || svc.indexOf(a.service) - svc.indexOf(b.service));
  for (const d of D) {
    const a = A[d.app], b = B[d.service], e = Math.max(1.5, d.v * k), t = d.suspect ? Math.max(3, e) : e, y = a.y + a.off, z = b.y + b.off;
    a.off += e; b.off += e; const on = sel === TOUT || sel === d.app;
    g += `<path d="M${x1 + 8},${y}C${m},${y} ${m},${z} ${x2 - 8},${z}V${z + t}C${m},${z + t} ${m},${y + t} ${x1 + 8},${y + t}Z" fill="var(--${d.suspect ? 'bad' : 'flow'})" opacity="${on ? (d.suspect ? 1 : .5) : .1}"/>`;
  }
  const noeud = (x, o, px, tx, an, on, bad) => `<g opacity="${on ? 1 : .35}"><title>${h(x)}</title><rect x="${px}" y="${o.y}" width="6" height="${o.e}" rx="1.5" fill="var(--${bad ? 'bad' : 'flow'})"/><text x="${tx}" y="${o.y + o.e / 2 - 2}" text-anchor="${an}">${h(couper(x, n))}</text><text class="v" x="${tx}" y="${o.y + o.e / 2 + 15}" text-anchor="${an}">${taille(o.v)}</text></g>`;
  for (const x of apps) g += noeud(x, A[x], x1, x1 - 8, 'end', sel === TOUT || sel === x, D.some(d => d.app === x && d.suspect));
  for (const x of svc) g += noeud(x, B[x], x2 - 6, x2 + 8, 'start', D.some(d => d.service === x && (sel === TOUT || sel === d.app)), D.some(d => d.service === x && d.suspect));
  mettre(s, g);
}

function jour() {
  const s = $('day'), W = s.clientWidth, H = S.heures.map(v => v / 1e6), b = 212;
  if (!W) return;
  const haut = Math.max(10, ...H), p = 10 ** Math.floor(Math.log10(haut)), mx = [1, 2, 3, 4, 5, 6, 8, 10].map(x => x * p).find(x => x >= haut);
  const g0 = 48, st = (W - g0) / Math.max(H.length, 6), saut = H.length > 12 ? (W < 480 ? 4 : 3) : W < 480 ? 2 : 1; let g = '';
  for (const i of [0, .5, 1]) { const y = b - i * 196; g += `<line x1="${g0}" x2="${W}" y1="${y}" y2="${y}" stroke="var(--line)"/><text class="v" x="${g0 - 8}" y="${y + 4}" text-anchor="end">${nb(mx * i, 1)}</text>`; }
  H.forEach((v, i) => {
    const e = v / mx * 196, x = g0 + i * st, w = Math.min(26, st - 4), q = x + (st - w) / 2, c = Math.min(4, e);
    g += `<path d="M${q},${b}V${b - e + c}q0,${-c} ${c},${-c}H${q + w - c}q${c},0 ${c},${c}V${b}Z" fill="var(--flow)"/><rect data-i="${i}" x="${x}" y="0" width="${st}" height="${b}" fill="transparent"/>`;
    if (i % saut === 0) g += `<text class="v" x="${x + st / 2}" y="234" text-anchor="middle">${i} h</text>`;
  });
  mettre(s, g);
}
let bulleFixe = null;
function bulle(i) { bulleFixe = i; $('tip').textContent = S.heures[i] === undefined ? '' : `De ${i} h à ${i + 1} h : ${taille(S.heures[i])}`; }
for (const e of ['pointerover', 'click']) $('day').addEventListener(e, x => { if (x.target.dataset.i) bulle(+x.target.dataset.i); });

function lignes() {
  const q = $('q').value.trim().toLowerCase(), f = S.flux.filter(d => (d.app + ' ' + d.service).toLowerCase().includes(q));
  mettre($('rows'), f.slice(0, 200).map(d => `<tr><td data-l="Application"><b>${h(d.app)}</b></td><td data-l="Service">${h(d.service)}</td><td data-l="Reçu">${taille(d.recu)}</td><td data-l="Envoyé">${taille(d.envoye)}</td><td data-l="Avis">${d.suspect ? '<b class="rouge">À vérifier</b>' : 'Rien d’anormal'}</td></tr>`).join(''));
  $('none').hidden = f.length > 0;
}

function entete() {
  const n = new Set(S.alertes.map(x => x.app)).size, a = S.alertes[0], c = S.classees[0];
  $('head').className = !S.ok ? 'off' : n ? 'alert' : '';
  $('quand').textContent = new Date(S.maintenant * 1000).toLocaleDateString('fr-FR', {weekday: 'long', day: 'numeric', month: 'long'}) + ', ' + heure(S.maintenant);
  $('title').textContent = !S.ok ? 'La capture est arrêtée' : n > 1 ? `${n} programmes à vérifier` : n ? 'Un programme à vérifier' : 'Rien d’anormal sur ton PC';
  let t = S.message ? `<p class="msg">${h(S.message)}</p>` : '';
  if (a) t += `<p>${h(a.texte)} ${h(a.conseil)}</p>`;
  else if (S.ok) t += `<p>Aucune alerte.</p>`;
  if (S.ok && S.apprentissage) t += '<p>L’outil apprend tes habitudes aujourd’hui.</p>';
  mettre($('texte'), t);
  mettre($('act'), a ? `<button data-k="ok" data-app="${h(a.app)}" data-c="1">Je connais ce programme</button><button class="ghost" data-k="faits" aria-expanded="${faits}">${faits ? 'Masquer' : 'Voir'} les détails techniques</button>`
    : c ? `<button class="ghost" data-k="ok" data-app="${h(c.app)}" data-c="0">Rouvrir la dernière alerte</button>` : '');
  const d = a?.detail; $('facts').hidden = !(faits && d);
  if (d) mettre($('facts'), [['Fichier', d.chemin || 'inconnu'], ['Destination', `${d.ip}, port ${d.port} (${d.proto})`], ['Première connexion', new Date(d.debut * 1000).toLocaleString('fr-FR')], ...S.alertes.filter(x => x.app === a.app).map((x, i) => [i ? 'Autre signe' : 'Pourquoi', (i ? x.texte + ' ' : '') + x.pourquoi])].map(x => `<div><dt>${x[0]}</dt><dd>${h(x[1])}</dd></div>`).join(''));
}

function dire() {
  if (sel === TOUT || sel === AUTRES) {
    const t = parApp(S.flux), a = [...t.keys()].sort((x, y) => t.get(y) - t.get(x))[0], g = S.flux.find(f => f.app === a);
    mettre($('tell'), sel === AUTRES ? '<h3>Les applications discrètes</h3><p>Le détail est dans le tableau, plus bas.</p>'
      : g ? `<h3>${h(a)} est le plus actif</h3><p>${taille(t.get(a))} aujourd’hui, surtout avec ${h(g.service)} (${taille(vol(g))}).</p>`
      : '<h3>Rien à montrer pour l’instant</h3><p>Les premières connexions arrivent.</p>');
    return;
  }
  const f = S.flux.filter(d => d.app === sel), r = f.reduce((x, d) => x + d.recu, 0), e = f.reduce((x, d) => x + d.envoye, 0), al = S.alertes.find(a => a.app === sel);
  let t = `<h3>${h(sel)}</h3><p>${h(phrase(S.textes_app[sel] || 'Programme inconnu de l’outil.'))}</p><p>${taille(r)} reçus, ${taille(e)} envoyés.</p>`;
  for (const d of f.slice(0, 2)) { const x = S.textes_service[d.service]; if (x) t += `<p><b>${h(d.service)}.</b> ${S.services_ia.includes(d.service) ? h(x) + ' <span class="soft">(IA)</span>' : h(phrase(x))}</p>`; }
  mettre($('tell'), t + `<p class="avis ${al ? 'bad' : ''}">Avis : ${al ? 'à vérifier' : 'rien d’anormal'}</p>`);
}

function ia() {
  const I = S.ia, n = I.attente.length;
  mettre($('iaetat'), `<p>Facultatif. Elle explique les services inconnus à partir de l’application, du domaine et d’un volume arrondi, rien d’autre.</p>
<label class="switch"><input type="checkbox" data-k="ia" ${I.active ? 'checked' : ''}>Utiliser l’IA</label>
${I.active ? `<label class="switch"><input type="checkbox" data-k="auto" ${I.auto ? 'checked' : ''} ${I.journal.length ? '' : 'disabled'}>Envoyer les prochains sans me demander</label>${I.journal.length ? '' : '<p class="soft">Après un premier envoi relu.</p>'}` : ''}
${I.active && !I.cle ? '<p><b>Il manque ta clé d’API.</b> Ferme l’outil, puis lance cle.bat.</p>' : ''}${I.erreur ? `<p class="rouge"><b>${h(I.erreur)}</b></p>` : ''}`);
  for (const x of I.attente) if (!vus.has(x.domaine)) { vus.add(x.domaine); coches.add(x.domaine); }
  coches = new Set([...coches].filter(d => I.attente.some(x => x.domaine === d)));
  mettre($('iafile'), !I.active ? '<h3>L’IA est désactivée</h3><p>Rien ne lui est envoyé.</p>' : !n ? '<h3>Rien en attente</h3>'
    : `<h3>${n > 1 ? n + ' envois' : 'Un envoi'} en attente de ton accord</h3><p>Le texte exact :</p><ul class="sent">${I.attente.map(x => `<li><label><input type="checkbox" data-k="d:${h(x.domaine)}" data-d="${h(x.domaine)}" ${coches.has(x.domaine) ? 'checked' : ''}><code>${h(x.envoi)}</code></label></li>`).join('')}</ul>
<div class="act"><button data-k="envoyer" ${coches.size && !occupe ? '' : 'disabled'}>${occupe ? 'Envoi en cours' : 'Envoyer la sélection'}</button><button data-k="garder" ${coches.size && !occupe ? '' : 'disabled'}>Garder sur mon PC</button></div>`);
  mettre($('iajournal'), I.journal.length ? `<ul class="log">${I.journal.map(x => `<li><time>${heure(x.t)}</time><span><code>${h(JSON.stringify(x.envoi))}</code><br>${h(x.reponse)}</span></li>`).join('')}</ul>` : '<p>Rien n’a été envoyé.</p>');
  mettre($('iagardes'), I.gardes.length ? `<ul class="log une">${I.gardes.map(x => `<li><span>${h(x.domaine)} <span class="soft">(${h(x.raison)})</span></span></li>`).join('')}</ul>` : '<p>Aucun site sensible rencontré.</p>');
  $('consigne').textContent = I.consigne + ' Modèle : ' + I.modele + '.';
}

function tout() {
  const t = S.flux.reduce((x, d) => x + vol(d), 0), e = S.flux.reduce((x, d) => x + d.envoye, 0), volumes = parApp(vue()), noms = [...volumes.keys()];
  noms.sort((a, b) => (a === AUTRES) - (b === AUTRES) || volumes.get(b) - volumes.get(a));
  if (sel !== TOUT && !noms.includes(sel)) sel = TOUT;
  $('total').textContent = t ? `${taille(t)} échangés depuis minuit, dont ${taille(e)} envoyés.` : 'Aucun échange depuis minuit.';
  mettre($('chips'), t ? [TOUT, ...noms].map(a => `<button data-k="${h(a)}" data-a="${h(a)}" aria-pressed="${a === sel}">${h(a)}</button>`).join('') : '');
  mettre($('log'), S.journal.map(l => { const b = suspecte(l.app); return `<li><time>${heure(l.t)}</time><span class="${b ? 'bad' : ''}">${h(l.app)} a contacté ${l.service === 'Réseau local' ? 'un appareil du réseau local' : h(l.service)}.</span></li>`; }).join('') || '<li><span></span><span>Rien pour l’instant.</span></li>');
  entete(); flow(); jour(); dire(); lignes(); ia();
  bulle(bulleFixe ?? S.heures.length - 1);
}
async function lire() {
  try { S = await api('/api/etat'); tout(); }
  catch (e) { if (e.message === '404') return location.reload(); $('head').className = 'off'; $('title').textContent = 'L’outil est fermé'; mettre($('texte'), '<p>Relance lancer.bat, puis recharge cette page.</p>'); mettre($('act'), ''); $('facts').hidden = true; if (!(e instanceof TypeError)) console.error(e); }
}
async function faire(chemin, corps) { try { await api(chemin, corps); } catch (e) { console.error(e); } await lire(); }

document.addEventListener('click', async e => {
  const b = e.target.closest('button'); if (!b || !S) return;
  if (b.dataset.a) { sel = b.dataset.a; tout(); }
  else if (b.dataset.k === 'ok') faire('/api/alerte', {app: b.dataset.app, classee: b.dataset.c === '1'});
  else if (b.dataset.k === 'faits') { faits = !faits; entete(); }
  else if (b.dataset.k === 'envoyer' || b.dataset.k === 'garder') {
    const domaines = [...coches]; occupe = true; ia();
    try { await api(b.dataset.k === 'envoyer' ? '/api/ia/envoyer' : '/api/ia/garder', {domaines}); } catch (x) { console.error(x); }
    occupe = false; lire();
  }
});
document.addEventListener('change', e => {
  const c = e.target;
  if (c.dataset.d) { c.checked ? coches.add(c.dataset.d) : coches.delete(c.dataset.d); ia(); }
  else if (c.dataset.k === 'ia') faire('/api/ia', {active: c.checked});
  else if (c.dataset.k === 'auto') faire('/api/ia', {auto: c.checked});
});
$('q').addEventListener('input', () => S && lignes());
let largeur = 0;
const ro = new ResizeObserver(() => { const w = $('flow').clientWidth; if (S && w !== largeur) { largeur = w; flow(); jour(); } });
ro.observe(document.body);
lire(); setInterval(() => { if (!occupe) lire(); }, 5000);
}
