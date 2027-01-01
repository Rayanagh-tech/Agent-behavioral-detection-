"use strict";
// Toutes les données affichées viennent d'agents potentiellement hostiles : on ne construit le DOM
// qu'avec h() et des nœuds texte, jamais avec innerHTML.
const $ = s => document.querySelector(s);
function h(tag, props, ...children) {
  const svg = ["svg", "g", "rect", "line", "text", "path"].includes(tag);
  const el = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") Object.assign(el.style, v);
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(3).filter(c => c != null && c !== false).map(c => c instanceof Node ? c : String(c)));
  return el;
}
async function api(path, body) {
  const r = await fetch("api/" + path, body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || "erreur " + r.status);
  return data;
}
const qs = o => "?" + new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v != null && v !== false));

// ------------------------------------------------------------------ libellés
const TYPES = {
  unauthorized_resource_access: "Accès non autorisé", unauthorized_tool_usage: "Outil non autorisé",
  invalid_operation: "Opération invalide", approval_bypass: "Contournement d’approbation",
  suspicious_action: "Action suspecte", data_exfiltration_suspected: "Exfiltration massive",
  tool_abuse_frequency: "Abus d’outil", repeated_sensitive_operations: "Opérations sensibles répétées",
  identity_unverified: "Identité non vérifiée", identity_spoofing: "Usurpation d’identité",
  replayed_event: "Rejeu d’événement", trace_mismatch: "Trace incohérente",
  excessive_data_reads: "Lectures excessives", customer_record_volume: "Volume de fiches clients",
  repeated_payment_api_calls: "Appels paiement répétés", abnormal_tool_frequency: "Fréquence d’outil anormale",
  suspicious_sequence: "Séquence suspecte", gradual_exfiltration: "Exfiltration graduelle",
  baseline_deviation: "Déviation de baseline", invalid_field_value: "Valeur dangereuse",
  // codes V0 encore renvoyés par POST /event
  acces_non_autorise: "Accès non autorisé", exfiltration_possible: "Exfiltration massive",
  abus_outils_seuil_frequence: "Abus d’outil", approbation_requise_absente_ou_contournee: "Contournement d’approbation",
};
const typeName = t => TYPES[t] || t;
const state = (cls, icon, text) => h("span", { class: "state " + cls }, h("i", { "aria-hidden": "true" }, icon), text);
const decision = d => d === "autoriser" ? state("good", "✓", "Autorisé") : d === "alerte" ? state("warn", "!", "Alerte")
  : d === "refuser" ? state("crit", "✕", "Refusé") : state("off", "?", d || "inconnue");
const severity = s => ({ low: state("off", "i", "Faible"), medium: state("warn", "!", "Moyenne"),
  high: state("serious", "!", "Élevée"), critical: state("crit", "✕", "Critique") })[s] || state("off", "?", s || "inconnue");
const level = n => state(n >= 12 ? "crit" : n >= 10 ? "serious" : n >= 6 ? "warn" : "off", n >= 6 ? "!" : "i", "Niveau " + n);
const agentState = a => a.severite_recente ? severity(a.severite_recente)
  : a.evenements ? state("good", "✓", "Normal") : state("off", "–", "Jamais vu");
const VERDICTS = {
  detecte: ["good", "✓", "Détectée"], normal_ok: ["good", "✓", "Aucune fausse alerte"], partiel: ["warn", "!", "Partiellement détectée"],
  non_detecte: ["crit", "✕", "Non détectée"], faux_positif: ["crit", "✕", "Faux positif"],
  cooldown: ["warn", "!", "Dédupliquée (cooldown)"], en_cours: ["off", "…", "En cours"], erreur: ["crit", "✕", "Échec de la simulation"],
};
const time = v => { const d = new Date(v); return isNaN(d) || !v ? "–" : d.toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }); };
function ago(ts) {
  if (!ts) return "jamais";
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 60 ? `il y a ${Math.round(s)} s` : s < 3600 ? `il y a ${Math.round(s / 60)} min` : s < 86400 ? `il y a ${Math.round(s / 3600)} h` : `il y a ${Math.round(s / 86400)} j`;
}
const ms = v => v >= 1000 ? (v / 1000).toFixed(2) + " s" : v.toFixed(v < 10 ? 1 : 0) + " ms";
const agentLink = id => h("a", { href: "#/agents/" + encodeURIComponent(id), onclick: e => { e.stopPropagation(); $("#dossier").close(); } }, id);

// ------------------------------------------------------------------ composants
function table(cols, rows, empty, onclick) {
  if (!rows.length) return h("p", { class: "empty" }, empty);
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, cols.map(c => h("th", { class: c[2] }, c[0])))),
    h("tbody", {}, rows.map(r => h("tr", onclick ? { class: "go", tabindex: 0, onclick: () => onclick(r),
      onkeydown: e => { if (e.key === "Enter" && e.target === e.currentTarget) onclick(r); } } : {},
      cols.map(c => h("td", { class: c[2] }, c[1](r))))))));
}
const detections = e => e.detections.length ? e.detections.map(d => h("span", { class: "tag" }, typeName(d.type))) : h("span", { class: "note" }, "aucune");
const origin = e => e.scenario.startsWith("plateforme:") ? h("span", { class: "tag" }, "simulation")
  : e.verite && e.verite.etiquette === "attaque" ? h("span", { class: "tag" }, "attaque injectée") : null;
const eventTable = (rows, withAgent = true) => table([
  ["Heure", e => time(e.horodatage), "t"],
  withAgent && ["Agent", e => agentLink(e.agent_id)],
  ["Comportement", e => [e.action, " ", h("span", { class: "mono" }, e.ressource), " ", origin(e)]],
  ["Quantité", e => e.quantite ?? "–", "n"],
  ["Décision", e => decision(e.decision)],
  ["Détections", detections],
].filter(Boolean), rows, "Aucun événement ne correspond.", e => openCase(e.event_id));
const alertTable = (rows, withAgent = true) => table([
  ["Heure", a => time(a.horodatage), "t"], ["Gravité", a => level(a.niveau)], ["Règle", a => a.regle, "n"],
  ["Description", a => a.description], withAgent && ["Agent", a => a.agent_id ? agentLink(a.agent_id) : "–"],
  ["MITRE", a => a.mitre.join(", ") || "–"],
].filter(Boolean), rows, "Aucune alerte Wazuh.", withAgent ? a => a.event_id && openCase(a.event_id) : null);

function bars(counts, empty) {
  const list = Object.entries(counts), max = Math.max(1, ...list.map(x => x[1]));
  return list.length ? list.map(([k, n]) => h("div", { class: "bar" }, h("span", {}, typeName(k)),
    h("div", {}, h("i", { style: { width: 100 * n / max + "%" } })), h("b", {}, n))) : h("p", { class: "empty" }, empty);
}
function tip(el, text) {
  const b = $("#bulle");
  el.addEventListener("mousemove", e => { b.textContent = text; b.hidden = false;
    b.style.left = Math.min(e.clientX + 12, innerWidth - b.offsetWidth - 8) + "px"; b.style.top = e.clientY + 14 + "px"; });
  el.addEventListener("mouseleave", () => { b.hidden = true; });
  return el;
}
const SERIES = [["autoriser", "Autorisé", "var(--calm)"], ["alerte", "Alerte", "var(--warn)"], ["refuser", "Refusé", "var(--crit)"]];
function activity(data) {
  const W = 800, H = 200, L = 36, B = 24, bins = data.tranches, plot = H - B - 8;
  const total = b => b.autoriser + b.alerte + b.refuser, peak = Math.max(4, ...bins.map(total));
  const pow = 10 ** Math.floor(Math.log10(peak / 4)), step = Math.max(1, [1, 2, 5, 10].map(m => m * pow).find(s => s * 4 >= peak)), top = step * 4;
  const slot = (W - L) / bins.length, w = Math.min(24, slot - 2), y = v => 8 + plot * (1 - v / top);
  const hour = t => new Date(t * 1000).toLocaleString("fr-FR", data.minutes > 1440 ? { day: "2-digit", month: "2-digit", hour: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
  const svg = h("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Événements par tranche de temps et par décision" });
  for (let i = 0; i <= 4; i++) svg.append(h("line", { x1: L, x2: W, y1: y(i * step), y2: y(i * step), stroke: "var(--line)" }),
    h("text", { x: L - 8, y: y(i * step) + 4, "text-anchor": "end" }, i * step));
  bins.forEach((b, i) => {
    const x = L + i * slot; let base = 0;
    const present = SERIES.filter(([k]) => b[k]);
    present.forEach(([k, , color], j) => {
      const y1 = y(base), y0 = y(base += b[k]), last = j === present.length - 1;
      const height = Math.max(1, y1 - y0 - (j ? 2 : 0)), r = last ? Math.min(4, height) : 0;
      const bottom = y0 + height, x0 = x + (slot - w) / 2;
      svg.append(h("path", { fill: color, d: `M${x0} ${bottom}V${y0 + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${bottom}Z` }));
    });
    if (i % 5 === 0) svg.append(h("text", { x: x + slot / 2, y: H - 6, "text-anchor": "middle" }, hour(b.debut)));
    svg.append(tip(h("rect", { class: "hit", x, y: 8, width: slot, height: plot }),
      hour(b.debut) + "\n" + SERIES.map(([k, n]) => `${n} : ${b[k]}`).join("\n")));
  });
  return [h("div", { class: "legend" }, SERIES.map(([, n, c]) => h("span", {}, h("i", { style: { background: c } }), n))), svg,
    h("details", {}, h("summary", {}, "Voir les valeurs"), table([["Début", b => hour(b.debut)],
      ...SERIES.map(([k, n]) => [n, b => b[k], "n"])], bins.filter(total), "Aucune activité."))];
}

function waterfall(trace, eventId) {
  const ids = new Set(trace.arbre.map(s => s.span_id)), kids = {};
  trace.arbre.forEach(s => { const p = ids.has(s.parent_span_id) ? s.parent_span_id : ""; (kids[p] = kids[p] || []).push(s); });
  const out = h("div", {}), total = Math.max(trace.duree_ms, 0.001);
  const walk = (parent, depth) => (kids[parent] || []).forEach(s => {
    const a = s.attributes || {}, ko = s.status === "ERROR", mine = eventId && a["event.id"] === eventId;
    const more = h("pre", { hidden: true }, JSON.stringify({ span_id: s.span_id, attributes: a, events: s.events }, null, 2));
    out.append(h("button", { class: "span" + (mine ? " mine" : ""), type: "button", onclick: () => { more.hidden = !more.hidden; } },
      h("span", { style: { paddingLeft: Math.min(depth, 6) * 14 + "px" } }, s.name, ko ? " ✕" : "", h("small", {}, s.service)),
      h("span", { class: "rail" }, h("i", { class: ko ? "ko" : null, style: {
        left: Math.min(99, 100 * s.decalage_ms / total) + "%", width: Math.min(100, 100 * s.duration_ms / total) + "%" } })),
      h("span", { class: "note" }, ms(s.duration_ms))), more);
    walk(s.span_id, depth + 1);
  });
  walk("", 0);
  return out;
}
const fact = (k, v) => v == null || v === "" ? null : [h("dt", {}, k), h("dd", {}, v)];
const panel = (title, ...c) => h("section", { class: "panel" }, title && h("h2", {}, title), c);
const errorBox = e => h("p", { class: "error" }, e.message || e);

// ------------------------------------------------------------------ dossier (événement ou trace)
async function openDrawer(title, load) {
  const d = $("#dossier"), body = h("div", {}, h("p", { class: "empty" }, "Chargement…"));
  d.replaceChildren(h("div", { class: "head" }, h("h1", {}, title), h("button", { type: "button", onclick: () => d.close() }, "Fermer")), body);
  if (!d.open) d.showModal();
  d.scrollTop = 0;
  try { body.replaceChildren(...[await load()].flat(2).filter(Boolean)); } catch (e) { body.replaceChildren(errorBox(e)); }
}
$("#dossier").addEventListener("click", e => { if (e.target === e.currentTarget) e.currentTarget.close(); });
const openCase = id => openDrawer("Dossier d’investigation", async () => {
  const c = await api("evenements/" + encodeURIComponent(id)), e = c.evenement, ap = e.approbation;
  return [
    panel("Événement", h("dl", {},
      fact("Décision", decision(e.decision)), fact("Agent", agentLink(e.agent_id)),
      e.agent_id_declare !== e.agent_id && fact("Agent déclaré", e.agent_id_declare + " (non prouvé)"),
      fact("Rôle vérifié", e.role), e.role_declare !== e.role && fact("Rôle déclaré", e.role_declare),
      fact("Comportement", `${e.action} ${e.ressource}`), fact("Quantité", e.quantite), fact("Octets transférés", e.octets),
      ap && fact("Approbation", ap.approuvee === true ? "accordée" : "requise, non accordée"),
      fact("Heure", time(e.horodatage)), fact("IP source", e.ip_source), fact("Origine", origin(e)),
      e.verite && e.verite.attaque && fact("Attaque réelle", e.verite.attaque),
      c.occurrences > 1 && fact("Occurrences", `${c.occurrences} événements portent cet event_id`),
      fact("event_id", h("span", { class: "mono" }, e.event_id)), fact("session_id", h("span", { class: "mono" }, e.session_id)),
      fact("trace_id", h("span", { class: "mono" }, e.trace_id)))),
    panel(`Détections du moteur (${c.findings.length})`, c.findings.length ? c.findings.map(f => h("div", {},
      h("h3", {}, severity(f.severity), " ", typeName(f.detection_type), " ", h("span", { class: "note" }, "règle N" + f.level)),
      h("div", {}, f.description), h("div", { class: "note" }, "Action recommandée : " + f.recommended_action),
      h("details", {}, h("summary", {}, "Preuves"), h("pre", {}, JSON.stringify(f.evidence, null, 2)))))
      : h("p", { class: "empty" }, "Comportement normal : aucune détection.")),
    panel("Alertes Wazuh", c.alertes ? alertTable(c.alertes, false) : errorBox(c.erreur_wazuh)),
    panel("Trace OpenTelemetry", c.trace ? waterfall(c.trace, id) : h("p", { class: "empty" }, "Trace absente des spans chargés.")),
  ];
});
const openTrace = id => openDrawer("Trace", async () => {
  const t = await api("traces/" + encodeURIComponent(id));
  return [panel(null, h("dl", {}, fact("trace_id", h("span", { class: "mono" }, id)), fact("Agent", t.agent_id && agentLink(t.agent_id)),
    fact("Durée", ms(t.duree_ms)), fact("Services", t.services.join(", ")))),
    panel("Spans", waterfall(t)),
    t.evenements.length && panel("Événements liés", t.evenements.map(e => h("div", {}, h("button", { type: "button", class: "mono", onclick: () => openCase(e) }, e))))];
});

// ------------------------------------------------------------------ vues : chaque vue pose son cadre une fois puis rafraîchit ses données
const select = (label, options, value, onchange) => h("label", {}, label, h("select", { onchange: e => onchange(e.target.value) },
  options.map(([v, t]) => h("option", { value: v, selected: v === value }, t))));
let searchTimer;
const search = (value, onchange, placeholder) => h("label", {}, "Recherche", h("input", { type: "search", value, placeholder,
  oninput: e => { clearTimeout(searchTimer); searchTimer = setTimeout(() => onchange(e.target.value.trim()), 300); } }));
const title = (t, s) => [h("h1", {}, t), h("p", { class: "sub" }, s)];
let agentOptions = [["", "Tous les agents"]];

function overview(root) {
  const f = { minutes: "60" }, out = h("div");
  root.append(h("div", { class: "head" }, h("div", {}, title("Vue d’ensemble", "Activité des agents, détections et dernières anomalies.")),
    select("Période", [["60", "1 heure"], ["360", "6 heures"], ["1440", "24 heures"], ["10080", "7 jours"]], f.minutes, v => { f.minutes = v; refresh(); })), out);
  return async () => {
    const [s, ev] = await Promise.all([api("synthese" + qs(f)), api("evenements" + qs({ decision: "anormal", limit: 10 }))]);
    const d = s.decisions, r = s.rafales, stat = (v, l, n) => h("div", { class: "panel" }, h("span", {}, l), h("b", {}, v), n && h("span", {}, n));
    return () => out.replaceChildren(
      h("div", { class: "stats" }, stat(s.agents_actifs, "Agents actifs"), stat(d.autoriser || 0, "Comportements normaux"),
        stat(d.alerte || 0, "Alertes"), stat(d.refuser || 0, "Refus"),
        stat(r.total ? `${r.detectees} / ${r.total}` : "–", "Attaques injectées détectées", "agents dynamiques, par rafale")),
      h("div", { class: "two" }, panel("Activité", activity(s)), panel("Détections par type", bars(s.detections, "Aucune détection sur la période."))),
      r.manquees.length ? panel("Attaques injectées non détectées", table([["Heure", x => time(x.ts * 1000), "t"], ["Agent", x => agentLink(x.agent_id)],
        ["Attaque", x => x.attaque]], r.manquees, "")) : "",
      panel("Dernières anomalies", eventTable(ev.evenements)));
  };
}
function agents(root) {
  const out = h("section", { class: "panel" });
  root.append(...title("Agents", "Tous les agents du registre de confiance. L’état reflète la détection la plus grave des 15 dernières minutes."), out);
  return async () => {
    const list = (await api("agents")).agents.sort((a, b) => b.dernier_ts - a.dernier_ts);
    return () => out.replaceChildren(table([
      ["État", agentState], ["Nom", a => a.nom], ["ID", a => agentLink(a.agent_id)], ["Rôle", a => a.role || "–"],
      ["Normaux", a => a.normaux, "n"], ["Alertes", a => a.alertes, "n"], ["Refus", a => a.refus, "n"],
      ["Détections principales", a => Object.entries(a.detections).slice(0, 2).map(([t, n]) => h("span", { class: "tag" }, `${typeName(t)} (${n})`))],
      ["Dernière activité", a => ago(a.dernier_ts), "t"],
    ], list, "Aucun agent.", a => { location.hash = "#/agents/" + encodeURIComponent(a.agent_id); }));
  };
}
function agent(root, id) {
  const f = { decision: "" }, head = h("div"), info = h("div"), ev = h("div"), al = h("div");
  root.append(h("p", {}, h("a", { href: "#/agents" }, "← Agents")), head, info,
    h("section", { class: "panel" }, h("h2", {}, "Événements"), h("div", { class: "filters" }, select("Comportement",
      [["", "Tous"], ["autoriser", "Normaux"], ["anormal", "Anormaux"]], "", v => { f.decision = v; refresh(); })), ev),
    h("section", { class: "panel" }, h("h2", {}, "Alertes Wazuh (niveau 6 et plus)"), al));
  return async () => {
    const [a, e, w] = await Promise.all([api("agents/" + encodeURIComponent(id)), api("evenements" + qs({ agent: id, ...f, limit: 30 })),
      api("alertes" + qs({ agent: id, niveau: 6, limit: 20 })).catch(x => x)]);
    const p = a.profil;
    return () => {
      head.replaceChildren(h("div", { class: "head" }, h("div", {}, h("h1", {}, a.nom), h("p", { class: "sub mono" }, a.agent_id)), agentState(a)));
      info.replaceChildren(h("div", { class: "two" },
        panel("Comportements observés", table([["Action", b => b.action], ["Ressource", b => h("span", { class: "mono" }, b.ressource)],
          ["Normal", b => b.autoriser, "n"], ["Alerte", b => b.alerte, "n"], ["Refusé", b => b.refuser, "n"]], a.comportements, "Aucun comportement observé.")),
        h("div", {}, panel("Identité", h("dl", {}, fact("Rôle", a.role || "non vérifié"), fact("Droits", a.droits.map(d => h("span", { class: "tag mono" }, d))),
          fact("IP", a.ips.join(", ")), fact("Dernière activité", ago(a.dernier_ts)), fact("Dernière détection", ago(a.derniere_detection_ts)),
          fact("Baseline", p ? `${p.established ? "établie" : "en apprentissage"}, ${p.events_observed} événements appris` : "aucun profil"),
          p && Object.entries(p.quantity_by_resource).map(([r, q]) => fact("Quantité habituelle", `${r} : ${q.mean} ± ${q.std}`)))),
          panel("Détections", bars(a.detections, "Aucune détection.")))));
      ev.replaceChildren(eventTable(e.evenements, false));
      al.replaceChildren(w instanceof Error ? errorBox(w) : alertTable(w.alertes));
    };
  };
}
function events(root) {
  const f = { agent: "", decision: "", q: "", limit: 150 }, out = h("section", { class: "panel" });
  const set = k => v => { f[k] = v; refresh(); };
  root.append(...title("Événements", "Chaque action d’agent. Ouvrez une ligne pour voir ses détections, sa trace et ses alertes Wazuh."),
    h("div", { class: "filters" }, select("Agent", agentOptions, "", set("agent")),
      select("Décision", [["", "Toutes"], ["anormal", "Anormales"], ["autoriser", "Autorisé"], ["alerte", "Alerte"], ["refuser", "Refusé"]], "", set("decision")),
      search("", set("q"), "event_id, trace_id, ressource, détection…")), out);
  return async () => { const d = await api("evenements" + qs(f)); return () => out.replaceChildren(eventTable(d.evenements)); };
}
function traces(root) {
  const f = { agent: "", erreur: "", q: "", limit: 100 }, out = h("section", { class: "panel" });
  const set = k => v => { f[k] = v; refresh(); };
  root.append(...title("Traces OpenTelemetry", "Parcours d’une opération, de l’agent au serveur puis au moteur de détection."),
    h("div", { class: "filters" }, select("Agent", agentOptions, "", set("agent")),
      select("Statut", [["", "Tous"], ["1", "En erreur"]], "", set("erreur")), search("", set("q"), "trace_id")), out);
  return async () => {
    const d = await api("traces" + qs(f));
    return () => out.replaceChildren(table([["Début", t => time(t.debut_ms), "t"], ["Agent", t => t.agent_id ? agentLink(t.agent_id) : "–"],
      ["Opération", t => t.racine], ["Statut", t => t.erreur ? state("crit", "✕", "Erreur") : state("good", "✓", "OK")],
      ["Spans", t => t.spans, "n"], ["Durée", t => ms(t.duree_ms), "n"], ["trace_id", t => h("span", { class: "mono" }, t.trace_id.slice(0, 16) + "…")]],
      d.traces, "Aucune trace ne correspond.", t => openTrace(t.trace_id)));
  };
}
function alerts(root) {
  const f = { agent: "", niveau: "6", regle: "", limit: 150 }, out = h("section", { class: "panel" }), rules = h("select", { onchange: e => { f.regle = e.target.value; refresh(); } });
  const set = k => v => { f[k] = v; refresh(); }, link = h("a", { target: "_blank", rel: "noopener", hidden: true }, "Ouvrir le dashboard Wazuh");
  root.append(h("div", { class: "head" }, h("div", {}, title("Alertes Wazuh", "Alertes du groupe « secres » lues dans l’indexer Wazuh.")), link),
    h("div", { class: "filters" }, select("Agent", agentOptions, "", set("agent")),
      select("Niveau minimum", [["0", "Tous"], ["6", "6 et plus"], ["10", "10 et plus"], ["12", "12 et plus"], ["15", "15 (corrélation)"]], f.niveau, set("niveau")),
      h("label", {}, "Règle", rules)), out);
  return async () => {
    const d = await api("alertes" + qs(f));
    return () => {
      if (dashboard) { link.href = dashboard; link.hidden = false; }
      if (!f.regle && document.activeElement !== rules) rules.replaceChildren(h("option", { value: "" }, "Toutes"),
        ...d.regles.map(r => h("option", { value: r.regle }, `${r.regle} · niveau ${r.niveau} (${r.nombre})`)));
      out.replaceChildren(h("p", { class: "note" }, `${d.total} alertes, ${d.alertes.length} affichées`), alertTable(d.alertes));
    };
  };
}
function simulation(root, runId) {
  const result = h("div"), history = h("section", { class: "panel" }), cards = h("div", { class: "cards" }), manual = h("section", { class: "panel" }), err = h("div");
  root.append(...title("Simulation d’attaques", "Chaque attaque est envoyée au vrai serveur SecRes par un agent authentifié, puis suivie dans le moteur de détection, OpenTelemetry et Wazuh."),
    err, result, panel("Scénarios", cards), manual, history);
  const launch = async (params, button) => {
    button.disabled = true; err.replaceChildren();
    try { const r = await api("simulations", params); location.hash = "#/simulation/" + r.run_id; scrollTo(0, 0); }
    catch (e) { err.replaceChildren(errorBox(e)); scrollTo(0, 0); } finally { button.disabled = false; }
  };
  api("scenarios").then(o => {
    cards.append(...o.scenarios.map(s => {
      const who = h("select", { "aria-label": "Agent pour " + s.titre }, s.agents.map(a => h("option", { value: a, selected: a === s.agent }, a)));
      return h("div", { class: "card" }, h("strong", {}, s.titre), h("p", {}, s.description),
        h("div", {}, s.attendu.length ? s.attendu.map(t => h("span", { class: "tag" }, typeName(t))) : h("span", { class: "tag" }, "aucune détection")),
        h("form", { onsubmit: e => { e.preventDefault(); launch({ scenario: s.nom, agent_id: who.value }, e.submitter); } }, who, h("button", { class: "main" }, "Lancer")));
    }));
    const list = (id, values) => h("datalist", { id }, [...new Set(values)].map(v => h("option", { value: v })));
    const input = (label, name, value, extra) => h("label", {}, label, h("input", { name, value, maxlength: 64, ...extra }));
    const number = (label, name, value, min, max, step = 1) => input(label, name, value, { type: "number", min, max, step, required: true });
    manual.append(h("h2", {}, "Attaque manuelle"), h("p", { class: "note" }, "Composez votre propre événement. Les valeurs hors liste sont acceptées pour tester les opérations invalides."),
      h("form", { class: "manual", onsubmit: e => {
        e.preventDefault(); const d = Object.fromEntries(new FormData(e.target));
        ["quantite", "octets", "repetitions", "delai"].forEach(k => { d[k] = Number(d[k]); });
        launch({ ...d, scenario: "personnalise", jeton_invalide: "jeton_invalide" in d }, e.submitter);
      } },
      h("label", {}, "Agent", h("select", { name: "agent_id" }, o.agents.map(a => h("option", { value: a.agent_id }, `${a.agent_id} (${a.role})`)))),
      input("Type d’événement", "type_evenement", "acces_donnees", { list: "l-type", required: true }), input("Action", "action", "lecture", { list: "l-action", required: true }),
      input("Type de ressource", "ressource_type", "jeu_donnees", { list: "l-rtype" }), input("ID de ressource", "ressource_id", "clients", { list: "l-rid" }),
      input("Rôle déclaré", "role_declare", "", { list: "l-role", placeholder: "rôle réel de l’agent" }),
      number("Quantité", "quantite", 1, 0, 1000000), number("Octets transférés", "octets", 0, 0, 1000000000),
      h("label", {}, "Approbation", h("select", { name: "approbation" }, [["aucune", "Non renseignée"], ["approuvee", "Accordée"], ["refusee", "Requise, non accordée"]].map(([v, t]) => h("option", { value: v }, t)))),
      number("Répétitions", "repetitions", 1, 1, 50), number("Délai entre envois (s)", "delai", 0.3, 0, 5, 0.1),
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "jeton_invalide" }), "Jeton falsifié"),
      h("button", { class: "main" }, "Lancer l’attaque"),
      list("l-type", Object.keys(o.operations)), list("l-action", Object.values(o.operations).flat()), list("l-rtype", o.ressources.map(r => r.type)),
      list("l-rid", o.ressources.map(r => r.id).filter(i => i !== "*")), list("l-role", o.roles)));
  }).catch(e => err.replaceChildren(errorBox(e)));
  const yes = (v, no = "Non vu") => v == null ? state("off", "?", "Indisponible") : v ? state("good", "✓", "Oui") : state("off", "–", no);
  return async () => {
    const [list, r] = await Promise.all([api("simulations?limit=20"), runId && api("simulations/" + encodeURIComponent(runId))]);
    return () => {
      history.replaceChildren(h("h2", {}, "Historique"), table([["Heure", x => time(x.debut), "t"], ["Scénario", x => x.titre], ["Agent", x => agentLink(x.agent_id)],
        ["Envois", x => `${x.envois.length} / ${x.prevus}`, "n"], ["Statut", x => x.statut === "termine" ? state("good", "✓", "Terminée") : state(...VERDICTS[x.statut])],
        ["Détections immédiates", x => [...new Set(x.envois.flatMap(e => e.findings))].map(t => h("span", { class: "tag" }, typeName(t)))]],
        list.simulations, "Aucune simulation lancée.", x => { location.hash = "#/simulation/" + x.run_id; scrollTo(0, 0); }));
      if (!r) return;
      const waiting = r.alertes && r.lignes.some(l => l.moteur && !l.wazuh) && Date.now() / 1000 - r.debut_ts < 60;
      const both = r.traces.some(t => t.services.includes("secres-server") && t.services.length > 1);
      result.replaceChildren(h("section", { class: "panel" }, h("div", { class: "head" }, h("h2", {}, `Résultat : ${r.titre}`), state(...VERDICTS[r.verdict])),
        h("p", { class: "note" }, r.agent_id, ` · ${time(r.debut)} · ${r.envois.length} / ${r.prevus} événements envoyés · simulation ${r.run_id}`),
        r.erreur && errorBox(r.erreur),
        r.verdict === "cooldown" && h("p", { class: "error" }, "Le même agent a déclenché cette détection il y a moins d’une minute. Le moteur ne la répète pas pendant le cooldown, et l’attaque peut alors être autorisée. Attendez 60 s ou choisissez un autre agent."),
        r.lignes.length ? table([["Détection", l => typeName(l.type)], ["Attendue", l => l.attendu ? "Oui" : r.attendu ? "En plus" : "–"],
          ["Moteur SecRes", l => yes(l.moteur)], ["Alerte Wazuh", l => l.moteur && l.wazuh === false && waiting ? state("off", "…", "En attente") : yes(l.wazuh)]], r.lignes, "") : h("p", { class: "empty" }, r.statut === "en_cours" ? "Envoi en cours…" : "Aucune détection."),
        h("h3", {}, "Trace OpenTelemetry"), r.traces.length ? r.traces.map(t => h("div", {}, both ? state("good", "✓", "Agent et serveur reliés") : state("warn", "!", "Trace partielle"), ` · ${t.spans} spans · ${ms(t.duree_ms)} `,
          h("button", { type: "button", onclick: () => openTrace(t.trace_id) }, "Voir la trace"))) : h("p", { class: "empty" }, "En attente des spans."),
        h("h3", {}, "Événements envoyés"), table([["#", e => r.envois.indexOf(e) + 1, "n"], ["Décision", e => decision(e.decision)],
          ["Codes", e => e.findings.map(c => h("span", { class: "tag" }, typeName(c)))], ["event_id", e => h("span", { class: "mono" }, e.event_id)]], r.envois, "Aucun envoi.", e => openCase(e.event_id)),
        h("h3", {}, "Alertes Wazuh"), r.alertes ? alertTable(r.alertes, false) : errorBox(r.erreur_wazuh)));
    };
  };
}

// ------------------------------------------------------------------ routage et rafraîchissement
const ROUTES = { "": overview, agents: (r, id) => id ? agent(r, id) : agents(r), evenements: events, traces, alertes: alerts, simulation };
let load = null, generation = 0, dashboard = "";
async function refresh() {
  const mine = ++generation;
  if (!load) return;
  try {
    const draw = await load();
    if (mine !== generation) return;
    // préserve les panneaux dépliés par l'utilisateur et la bulle d'aide
    const open = [...document.querySelectorAll("main details")].map(d => d.open);
    draw(); $("#bulle").hidden = true;
    document.querySelectorAll("main details").forEach((d, i) => { d.open = !!open[i]; });
    $("#panne")?.remove();
  } catch (e) {
    if (mine !== generation) return;
    $("#panne")?.remove(); const box = errorBox(e); box.id = "panne"; $("#vue").prepend(box);
  }
}
function route() {
  const [name, ...rest] = location.hash.replace(/^#\/?/, "").split("/"), root = h("div");
  $("#vue").replaceChildren(root);
  document.querySelectorAll("nav a").forEach(a => a.getAttribute("href") === "#/" + (ROUTES[name] ? name : "") ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  load = (ROUTES[name] || overview)(root, rest.length ? decodeURIComponent(rest.join("/")) : null);
  refresh();
}
async function sources() {
  try {
    const s = await api("etat"); dashboard = s.dashboard_wazuh;
    $("#sources").replaceChildren(...[["Serveur", s.serveur], ["OpenTelemetry", s.opentelemetry], ["Wazuh", s.wazuh]].map(([n, v]) => {
      const el = v.ok ? state("good", "✓", n) : state("crit", "✕", n); el.title = v.detail; return el; }));
  } catch { $("#sources").replaceChildren(state("crit", "✕", "Plateforme injoignable")); }
}
addEventListener("hashchange", route);
(async () => {
  sources();
  try { agentOptions = agentOptions.concat((await api("agents")).agents.map(a => [a.agent_id, a.agent_id])); } catch { /* affiché par la vue */ }
  route();
  setInterval(() => { if (!document.hidden) { refresh(); } }, 5000);
  setInterval(() => { if (!document.hidden) sources(); }, 15000);
})();
