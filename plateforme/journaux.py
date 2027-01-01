"""Lecture incrémentale des journaux SecRes et corrélation en mémoire.

Sources (toutes dans ``logs/``) : evenements.jsonl, findings.jsonl, spans/*.jsonl (OpenTelemetry) et
verite_terrain-*.jsonl (agents dynamiques). Les jointures se font par ``finding_ids``, ``event_id`` et
``trace_id``. Le contenu des événements vient des agents : il n'est jamais supposé bien formé.
"""
import json
import threading
import time
from collections import Counter, OrderedDict, defaultdict, deque
from datetime import datetime
from pathlib import Path

MAX_EVENTS = 20000
MAX_TRACES = 20000
MAX_TAIL_BYTES = 24 * 1024 * 1024  # au démarrage, seule la fin des gros fichiers est relue
SEVERITIES = ["low", "medium", "high", "critical"]


def _dict(value):
    return value if isinstance(value, dict) else {}


def _text(value, limit=200):
    return "" if value is None else str(value)[:limit]


def to_epoch(text):
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


class Tailer:
    """Renvoie les nouvelles lignes JSON complètes d'un fichier ; gère troncature et ligne en cours d'écriture."""

    def __init__(self, path, max_bytes=MAX_TAIL_BYTES):
        self.path, self.max_bytes, self.offset = Path(path), max_bytes, None

    def poll(self):
        try:
            size = self.path.stat().st_size
        except OSError:
            return []
        skip_partial = False
        if self.offset is None:
            self.offset = max(0, size - self.max_bytes)
            skip_partial = self.offset > 0
        elif size < self.offset:  # fichier vidé ou remplacé
            self.offset = 0
        if size == self.offset:
            return []
        with self.path.open("rb") as handle:
            handle.seek(self.offset)
            data = handle.read(size - self.offset)
        end = data.rfind(b"\n") + 1
        self.offset += end
        lines = data[:end].split(b"\n")
        records = []
        for line in lines[1:] if skip_partial else lines:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict):
                records.append(record)
        return records


def normaliser_evenement(raw):
    ident, res, acteur = _dict(raw.get("identite")), _dict(raw.get("ressource")), _dict(raw.get("acteur"))
    return {
        "event_id": _text(ident.get("event_id") or raw.get("event_id")),
        "parent_event_id": _text(ident.get("parent_event_id")),
        "trace_id": _text(ident.get("trace_id") or raw.get("trace_id")),
        "session_id": _text(ident.get("session_id")),
        "agent_id": _text(ident.get("agent_id") or raw.get("agent_id") or "unknown"),
        "agent_id_declare": _text(raw.get("agent_id")),
        "role": _text(ident.get("agent_role")),
        "role_declare": _text(acteur.get("role")),
        "verifie": ident.get("verifie") is True,
        "drapeaux": [_text(f) for f in ident.get("drapeaux") or []],
        "horodatage": _text(raw.get("recu_le")),
        "ts": to_epoch(raw.get("recu_le")),
        "type": _text(raw.get("type_evenement")),
        "action": _text(raw.get("action")),
        "ressource": f"{_text(res.get('type'))}/{_text(res.get('id'))}",
        "quantite": raw.get("quantite"),
        "octets": raw.get("octets_transferes"),
        "approbation": _dict(raw.get("approbation")) or None,
        "ip_source": _text(raw.get("ip_source")),
        "scenario": _text(raw.get("etiquette_scenario")),
        "decision": _text(raw.get("decision")),
        "finding_ids": [_text(f) for f in raw.get("finding_ids") or []],
    }


class Journaux:
    def __init__(self, log_dir, clock=time.time, min_interval=1.0):
        self.log_dir, self.clock, self.min_interval = Path(log_dir), clock, min_interval
        self.events = deque()
        self.by_event = defaultdict(list)     # un event_id rejoué correspond à plusieurs événements
        self.by_trace = defaultdict(list)
        self.findings = OrderedDict()
        self.traces = {}                      # trace_id -> {"debut": ns, "spans": [...]}
        self.verite = OrderedDict()           # event_id -> étiquette des agents dynamiques
        self.rafales = OrderedDict()          # rafale_id -> attaque injectée, détectée ou non
        self._tailers = {}
        self._lock = threading.RLock()
        self._last = None

    # ------------------------------------------------------------------ ingestion
    def _poll(self, path):
        return self._tailers.setdefault(path, Tailer(path)).poll()

    def refresh(self, force=False):
        with self._lock:
            now = time.monotonic()
            if not force and self._last is not None and now - self._last < self.min_interval:
                return
            for finding in self._poll(self.log_dir / "findings.jsonl"):
                if finding.get("finding_id"):
                    self.findings[str(finding["finding_id"])] = finding
            for raw in self._poll(self.log_dir / "evenements.jsonl"):
                self._add_event(normaliser_evenement(raw))
            for path in sorted((self.log_dir / "spans").glob("spans-*.jsonl")):
                for span in self._poll(path):
                    self._add_span(span)
            for path in sorted(self.log_dir.glob("verite_terrain-*.jsonl")):
                for record in self._poll(path):
                    self._add_truth(record)
            while len(self.findings) > 2 * MAX_EVENTS:
                self.findings.popitem(last=False)
            while len(self.verite) > 2 * MAX_EVENTS:
                self.verite.popitem(last=False)
            while len(self.rafales) > MAX_EVENTS:
                self.rafales.popitem(last=False)
            if len(self.traces) > MAX_TRACES:
                oldest = sorted(self.traces, key=lambda t: self.traces[t]["debut"])
                for trace_id in oldest[:len(self.traces) - MAX_TRACES]:
                    del self.traces[trace_id]
            self._last = time.monotonic()

    def _add_event(self, event):
        self.events.append(event)
        self.by_event[event["event_id"]].append(event)
        self.by_trace[event["trace_id"]].append(event)
        if len(self.events) > MAX_EVENTS:
            old = self.events.popleft()
            for index, key in ((self.by_event, old["event_id"]), (self.by_trace, old["trace_id"])):
                index[key].remove(old)
                if not index[key]:
                    del index[key]

    def _add_span(self, span):
        if not span.get("trace_id") or not isinstance(span.get("start_ns"), int):
            return
        span["duration_ms"] = span.get("duration_ms") or 0
        entry = self.traces.setdefault(span["trace_id"], {"debut": span["start_ns"], "spans": []})
        entry["debut"] = min(entry["debut"], span["start_ns"])
        entry["spans"].append(span)

    def _add_truth(self, record):
        if record.get("event_id"):
            self.verite[record["event_id"]] = {"etiquette": record.get("etiquette"), "attaque": record.get("attaque")}
        burst = record.get("rafale_id")
        if burst:
            entry = self.rafales.setdefault(burst, {
                "rafale_id": burst, "agent_id": record.get("agent_id"), "attaque": record.get("attaque"),
                "ts": to_epoch(record.get("horodatage")), "detectee": False})
            entry["detectee"] = entry["detectee"] or record.get("decision") in ("alerte", "refuser")

    # ------------------------------------------------------------------ lecture
    def _view(self, event):
        """Événement enrichi de ses détections et de la vérité terrain."""
        found = [self.findings[f] for f in event["finding_ids"] if f in self.findings]
        return {**event,
                "detections": [{"type": f.get("detection_type"), "severite": f.get("severity"),
                                "niveau": f.get("level")} for f in found],
                "verite": self.verite.get(event["event_id"])}

    def evenements(self, agent=None, decision=None, recherche=None, limit=100):
        self.refresh()
        needle = (recherche or "").lower()
        out = []
        with self._lock:
            for event in reversed(self.events):
                if agent and event["agent_id"] != agent:
                    continue
                if decision == "anormal" and event["decision"] == "autoriser":
                    continue
                if decision and decision != "anormal" and event["decision"] != decision:
                    continue
                view = self._view(event)
                if needle:
                    fields = [event[k] for k in ("event_id", "trace_id", "session_id", "agent_id", "action",
                                                 "ressource", "ip_source", "scenario")]
                    fields += [str(d["type"]) for d in view["detections"]]
                    if not any(needle in f.lower() for f in fields):
                        continue
                out.append(view)
                if len(out) >= limit:
                    break
        return out

    def evenement(self, event_id):
        self.refresh()
        with self._lock:
            matches = self.by_event.get(event_id)
            if not matches:
                return None
            ids = [f for e in matches for f in e["finding_ids"]]
            return {"evenement": self._view(matches[-1]), "occurrences": len(matches),
                    "findings": [self.findings[f] for f in ids if f in self.findings]}

    def findings_pour(self, event_ids):
        self.refresh()
        with self._lock:
            return [self.findings[f] for eid in dict.fromkeys(event_ids) for e in self.by_event.get(eid, [])
                    for f in e["finding_ids"] if f in self.findings]

    def _trace_summary(self, trace_id):
        entry = self.traces[trace_id]
        spans, events = entry["spans"], self.by_trace.get(trace_id, [])
        end = max(s["start_ns"] + s["duration_ms"] * 1e6 for s in spans)
        ids = {s["span_id"] for s in spans}
        roots = [s for s in spans if s.get("parent_span_id") not in ids]
        agent = next((str(s["attributes"]["agent.id"]) for s in spans
                      if _dict(s.get("attributes")).get("agent.id")), "")
        decisions = Counter(e["decision"] for e in events)
        return {"trace_id": trace_id, "debut_ms": entry["debut"] / 1e6,
                "duree_ms": round((end - entry["debut"]) / 1e6, 2), "spans": len(spans),
                "services": sorted({str(s.get("service")) for s in spans}),
                "racine": min(roots or spans, key=lambda s: s["start_ns"])["name"],
                "agent_id": agent, "erreur": any(s.get("status") == "ERROR" for s in spans),
                "decisions": dict(decisions), "evenements": [e["event_id"] for e in events]}

    def liste_traces(self, agent=None, erreur=False, recherche=None, limit=100):
        self.refresh()
        out = []
        with self._lock:
            for trace_id in sorted(self.traces, key=lambda t: self.traces[t]["debut"], reverse=True):
                if recherche and recherche.lower() not in trace_id:
                    continue
                summary = self._trace_summary(trace_id)
                if (agent and summary["agent_id"] != agent) or (erreur and not summary["erreur"]):
                    continue
                out.append(summary)
                if len(out) >= limit:
                    break
        return out

    def trace(self, trace_id):
        self.refresh()
        with self._lock:
            if trace_id not in self.traces:
                return None
            spans = sorted(self.traces[trace_id]["spans"], key=lambda s: s["start_ns"])
            # start_ns dépasse la précision des nombres JavaScript : on envoie un décalage en ms
            return {**self._trace_summary(trace_id), "arbre": [
                {**{k: s.get(k) for k in ("span_id", "parent_span_id", "name", "service", "kind", "duration_ms",
                                          "status", "attributes", "events")},
                 "decalage_ms": round((s["start_ns"] - self.traces[trace_id]["debut"]) / 1e6, 3)} for s in spans]}

    def stats_agents(self):
        """Compteurs par agent vérifié sur les événements chargés."""
        self.refresh()
        now, stats = self.clock(), {}
        with self._lock:
            for event in self.events:
                s = stats.setdefault(event["agent_id"], {
                    "evenements": 0, "decisions": Counter(), "detections": Counter(), "comportements": {},
                    "dernier_ts": 0, "derniere_detection_ts": 0, "severite_recente": None, "ips": set()})
                s["evenements"] += 1
                s["decisions"][event["decision"]] += 1
                s["dernier_ts"] = max(s["dernier_ts"], event["ts"])
                s["ips"].add(event["ip_source"])
                key = (event["action"], event["ressource"])
                behaviour = s["comportements"].setdefault(key, {
                    "action": key[0], "ressource": key[1], "autoriser": 0, "alerte": 0, "refuser": 0})
                if event["decision"] in behaviour:
                    behaviour[event["decision"]] += 1
                for finding in (self.findings[f] for f in event["finding_ids"] if f in self.findings):
                    s["detections"][str(finding.get("detection_type"))] += 1
                    s["derniere_detection_ts"] = max(s["derniere_detection_ts"], event["ts"])
                    severity = finding.get("severity")
                    if now - event["ts"] <= 900 and severity in SEVERITIES:
                        known = s["severite_recente"]
                        if known is None or SEVERITIES.index(severity) > SEVERITIES.index(known):
                            s["severite_recente"] = severity
        for s in stats.values():
            s["comportements"] = sorted(s["comportements"].values(),
                                        key=lambda b: -(b["autoriser"] + b["alerte"] + b["refuser"]))
            s["decisions"], s["detections"] = dict(s["decisions"]), dict(s["detections"].most_common())
            s["ips"] = sorted(s["ips"])
        return stats

    def synthese(self, minutes=60, tranches=30):
        self.refresh()
        now = self.clock()
        width = minutes * 60 / tranches
        start = now - minutes * 60
        buckets = [{"debut": start + i * width, "autoriser": 0, "alerte": 0, "refuser": 0} for i in range(tranches)]
        decisions, types, active = Counter(), Counter(), set()
        with self._lock:
            for event in reversed(self.events):
                if event["ts"] < start:
                    continue
                bucket = buckets[min(tranches - 1, max(0, int((event["ts"] - start) / width)))]
                if event["decision"] in bucket:
                    bucket[event["decision"]] += 1
                decisions[event["decision"]] += 1
                active.add(event["agent_id"])
                for fid in event["finding_ids"]:
                    if fid in self.findings:
                        types[str(self.findings[fid].get("detection_type"))] += 1
            bursts = [r for r in self.rafales.values() if r["ts"] >= start]
        return {"minutes": minutes, "tranches": buckets, "decisions": dict(decisions),
                "detections": dict(types.most_common()), "agents_actifs": len(active - {"unknown"}),
                "rafales": {"total": len(bursts), "detectees": sum(r["detectee"] for r in bursts),
                            "manquees": [r for r in bursts if not r["detectee"]][-10:]}}
