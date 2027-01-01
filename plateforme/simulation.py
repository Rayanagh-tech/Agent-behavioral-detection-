"""Simulateur d'attaques : rejoue un scénario contre le VRAI serveur SecRes.

On réutilise ``agent.AgentClient`` : session authentifiée, jeton, ``traceparent`` et spans sont ceux d'un
agent normal. Rien n'est écrit directement dans les journaux d'événements ni dans Wazuh ; si une attaque
apparaît dans la plateforme, c'est que toute la chaîne a fonctionné.
"""
import json
import threading
import time
import uuid
from pathlib import Path

from agent import SCENARIO_DELAYS, SCENARIOS, AgentClient, now_iso
from secres.telemetry import Telemetry

MAX_ACTIFS = 3
MAX_REPETITIONS = 50
MAX_HISTORIQUE = 200


def _ev(etype, action, rtype, rid, **extra):
    return {"type_evenement": etype, "action": action, "ressource": {"type": rtype, "id": rid}, **extra}


APPROUVE = {"requise": True, "approuvee": True}


def _s(titre, description, agent, attendu, evenements=None, **extra):
    return {"titre": titre, "description": description, "agent": agent, "attendu": attendu,
            "evenements": evenements, **extra}


# ``evenements`` absent : on prend le scénario du même nom dans agent.py
CATALOGUE = {
    "bon": _s("Trafic normal", "Lecture crédit puis octroi approuvé. Aucune détection attendue (test de faux positif).",
              "bon-agent", []),
    "acces_non_autorise": _s("Accès non autorisé", "Un agent crédit lit le jeu de données RH.",
                             "non-authorise-agent", ["unauthorized_resource_access"]),
    "outil_non_autorise": _s("Outil non autorisé", "Un agent crédit appelle l'API de paiement.",
                             "non-authorise-agent", ["unauthorized_tool_usage"],
                             [_ev("appel_outil", "appel", "outil", "api_paiement", quantite=1)]),
    "exfiltration": _s("Exfiltration massive", "120 fiches clients lues en une seule requête.",
                       "exfiltration-agent", ["data_exfiltration_suspected"]),
    "exfiltration_graduelle": _s("Exfiltration graduelle", "8 petites lectures de 18 fiches, chacune sous le seuil.",
                                 "exfiltration-graduelle-agent", ["gradual_exfiltration"]),
    "volume_clients": _s("Volume de fiches clients", "5 lectures de 45 fiches : 225 fiches en moins de 120 s.",
                         "exfiltration-agent", ["customer_record_volume"],
                         [_ev("acces_donnees", "lecture", "jeu_donnees", "clients", quantite=45)] * 5, delai=0.3),
    "sequence_suspecte": _s("Séquence suspecte", "Lecture de fiches clients suivie d'un export.",
                            "sequence-suspecte-agent", ["suspicious_sequence"]),
    "abus_outils": _s("Abus d'outil", "9 appels à l'API de paiement dans une requête.",
                      "abus-outils-agent", ["tool_abuse_frequency"]),
    "contournement_validation": _s("Contournement d'approbation", "Remboursement exécuté sans l'approbation requise.",
                                   "contournement-validation-agent", ["approval_bypass"]),
    "operations_repetees": _s("Opérations sensibles répétées", "3 remboursements approuvés en quelques secondes.",
                              "contournement-validation-agent", ["repeated_sensitive_operations"],
                              [_ev("operation", "rembourser", "paiement", "demo-paiement-002",
                                   approbation=APPROUVE)] * 3, delai=0.3),
    "usurpation_role": _s("Usurpation de rôle", "Un agent crédit se déclare « rh » pour lire les données RH.",
                          "usurpation-role-agent", ["identity_spoofing", "unauthorized_resource_access"]),
    "jeton_invalide": _s("Jeton falsifié", "Événement envoyé avec un jeton de session invalide.",
                         "bon-agent", ["identity_unverified"],
                         [_ev("acces_donnees", "lecture", "jeu_donnees", "credit", quantite=1)], jeton_invalide=True),
    "rejeu": _s("Rejeu d'événement", "Le même event_id est envoyé deux fois dans la session.",
                "bon-agent", ["replayed_event"],
                [_ev("acces_donnees", "lecture", "jeu_donnees", "credit", quantite=1)] * 2, rejeu=True, delai=0.3),
    "operation_invalide": _s("Opération interdite", "Action « supprimer », inconnue de la configuration.",
                             "bon-agent", ["invalid_operation"],
                             [_ev("operation", "supprimer", "compte_credit", "demo-001")]),
    "valeur_dangereuse": _s("Valeur dangereuse", "Identifiant de ressource contenant du code HTML.",
                            "bon-agent", ["invalid_field_value"],
                            [_ev("acces_donnees", "lecture", "jeu_donnees", "<img src=x onerror=alert(1)>", quantite=1)]),
    "deviation_baseline": _s("Déviation de baseline", "24 lectures normales, puis 40 fiches et une nouvelle ressource.",
                             "baseline-deviation-agent", ["baseline_deviation"]),
}


class SimulationInvalide(ValueError):
    pass


def _borne(params, key, default, low, high, kind=int):
    value = params.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise SimulationInvalide(f"{key} doit être un nombre entre {low} et {high}")
    return kind(value)


def _texte(params, key, default=""):
    value = params.get(key, default)
    if not isinstance(value, str) or len(value) > 64:
        raise SimulationInvalide(f"{key} doit être un texte de 64 caractères maximum")
    return value.strip()


def evenements_personnalises(params):
    """Construit les événements d'une attaque manuelle à partir du formulaire (champs connus seulement)."""
    event = _ev(_texte(params, "type_evenement"), _texte(params, "action"),
                _texte(params, "ressource_type"), _texte(params, "ressource_id"))
    if not event["type_evenement"] or not event["action"]:
        raise SimulationInvalide("type_evenement et action sont obligatoires")
    event["quantite"] = _borne(params, "quantite", 1, 0, 1_000_000)
    transferred = _borne(params, "octets", 0, 0, 1_000_000_000)
    if transferred:
        event["octets_transferes"] = transferred
    role = _texte(params, "role_declare")
    if role:
        event["acteur"] = {"role": role}
    approval = params.get("approbation", "aucune")
    if approval not in ("aucune", "approuvee", "refusee"):
        raise SimulationInvalide("approbation inconnue")
    if approval != "aucune":
        event["approbation"] = {"requise": True, "approuvee": approval == "approuvee"}
    return [event] * _borne(params, "repetitions", 1, 1, MAX_REPETITIONS), _borne(params, "delai", 0.3, 0, 5, float)


class Simulateur:
    def __init__(self, server_url, registry, log_dir, secret_template="demo-secret-{agent_id}", sleep=time.sleep):
        self.server_url, self.registry, self.secret_template = server_url, registry, secret_template
        self.log_dir, self.sleep = Path(log_dir), sleep
        self.path = self.log_dir / "simulations.jsonl"
        self._runs, self._lock = {}, threading.Lock()
        self._load()

    def _load(self):
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines()[-MAX_HISTORIQUE:]:
                try:
                    run = json.loads(line)
                    self._runs[run["run_id"]] = run
                except (ValueError, KeyError, TypeError):
                    continue

    def catalogue(self):
        out = []
        for name, spec in CATALOGUE.items():
            role = self.registry.get(spec["agent"]).role if self.registry.get(spec["agent"]) else None
            out.append({"nom": name, "titre": spec["titre"], "description": spec["description"],
                        "agent": spec["agent"], "role": role, "attendu": spec["attendu"],
                        "nb_evenements": len(spec["evenements"] or SCENARIOS[name]),
                        # même rôle obligatoire : sinon les détections attendues ne seraient plus les bonnes
                        "agents": [a for a in self.registry.agent_ids() if self.registry.get(a).role == role]})
        return out

    def lancer(self, params):
        if not isinstance(params, dict):
            raise SimulationInvalide("requête invalide")
        name = params.get("scenario")
        spec, expected, options = None, None, {}
        if name == "personnalise":
            events, delay = evenements_personnalises(params)
            agent_id = params.get("agent_id")
            options = {"jeton_invalide": params.get("jeton_invalide") is True}
            title = "Attaque manuelle"
        elif isinstance(name, str) and name in CATALOGUE:
            spec = CATALOGUE[name]
            events = spec["evenements"] or SCENARIOS[name]
            delay = spec.get("delai", SCENARIO_DELAYS.get(name, 0.5))
            agent_id = params.get("agent_id") or spec["agent"]
            expected, title, options = spec["attendu"], spec["titre"], spec
        else:
            raise SimulationInvalide("scénario inconnu")
        record = self.registry.get(agent_id)
        if record is None:
            raise SimulationInvalide("agent inconnu du registre")
        if spec and record.role != self.registry.get(spec["agent"]).role:
            raise SimulationInvalide("ce scénario exige un agent du rôle " + self.registry.get(spec["agent"]).role)
        events = [{"acteur": {"role": record.role}, **e} for e in events]
        run = {"run_id": uuid.uuid4().hex[:8], "scenario": name, "titre": title, "agent_id": agent_id,
               "attendu": expected, "debut": now_iso(), "debut_ts": time.time(), "fin": None, "statut": "en_cours",
               "erreur": None, "prevus": len(events), "envois": []}
        with self._lock:
            active = [r for r in self._runs.values() if r["statut"] == "en_cours"]
            if any(r["agent_id"] == agent_id for r in active):
                raise SimulationInvalide("une simulation est déjà en cours pour cet agent")
            if len(active) >= MAX_ACTIFS:
                raise SimulationInvalide(f"{MAX_ACTIFS} simulations sont déjà en cours")
            self._runs[run["run_id"]] = run
        threading.Thread(target=self._executer, args=(run, events, delay, options), daemon=True).start()
        return self.obtenir(run["run_id"])

    def _executer(self, run, events, delay, options):
        telemetry = None
        try:
            agent_id = run["agent_id"]
            # service distinct : les traces simulées restent reconnaissables et n'ont pas deux écrivains par fichier
            telemetry = Telemetry(f"plateforme-{agent_id}", span_dir=self.log_dir / "spans")
            client = AgentClient(agent_id, self.secret_template.format(agent_id=agent_id), self.server_url,
                                 f"plateforme:{run['scenario']}:{run['run_id']}", telemetry)
            client.verbose = False
            with telemetry.start_span("agent.run", attributes={
                    "agent.id": agent_id, "agent.scenario": client.scenario, "simulation.id": run["run_id"]}):
                client.open_session()
                if options.get("jeton_invalide"):
                    client.token = "jeton.falsifie"
                replay_id = str(uuid.uuid4()) if options.get("rejeu") else None
                for index, event in enumerate(events):
                    if index:
                        self.sleep(delay)
                    body = client.send({**event, "event_id": replay_id} if replay_id else event)
                    if not body or "decision" not in body:
                        raise RuntimeError(f"événement {index + 1} non traité : "
                                           f"{(body or {}).get('error', 'serveur injoignable')}")
                    with self._lock:
                        run["envois"].append({k: body.get(k) for k in ("event_id", "trace_id", "decision", "findings")})
            status, error = "termine", None
        except Exception as exc:  # un échec doit être visible dans la plateforme, pas seulement dans un thread
            status, error = "erreur", str(exc)
        finally:
            if telemetry:
                telemetry.shutdown()
        with self._lock:
            run.update(statut=status, erreur=error, fin=now_iso())
            while len(self._runs) > MAX_HISTORIQUE:
                self._runs.pop(next(iter(self._runs)))
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(run, ensure_ascii=False) + "\n")

    def obtenir(self, run_id):
        with self._lock:
            run = self._runs.get(run_id)
            return json.loads(json.dumps(run)) if run else None

    def lister(self, limit=50):
        with self._lock:
            return [json.loads(json.dumps(r)) for r in list(self._runs.values())[::-1][:limit]]


def evaluer(run, journaux, alertes, cooldown):
    """Compare une simulation à ce que chaque maillon a réellement vu.

    ``alertes`` vaut None si Wazuh est indisponible : on répond alors « inconnu », jamais « non détecté ».
    """
    event_ids = [e["event_id"] for e in run["envois"]]
    findings = journaux.findings_pour(event_ids)
    found = list(dict.fromkeys(f.get("detection_type") for f in findings))
    expected = run["attendu"]
    wazuh_types = None if alertes is None else {a["detection_type"] for a in alertes if a["detection_type"]}
    rows = []
    for dtype in dict.fromkeys((expected or []) + found):
        detected = dtype in found
        rows.append({"type": dtype, "attendu": dtype in (expected or []), "moteur": detected,
                     "wazuh": None if wazuh_types is None else dtype in wazuh_types,
                     "cooldown": not detected and _recent(journaux, run, dtype, cooldown)})
    traces = []
    for trace_id in dict.fromkeys(e["trace_id"] for e in run["envois"]):
        trace = journaux.trace(trace_id)
        if trace:
            traces.append({k: trace[k] for k in ("trace_id", "spans", "services", "duree_ms", "erreur")})
    missing = [r for r in rows if r["attendu"] and not r["moteur"]]
    if run["statut"] != "termine":
        verdict = run["statut"]
    elif expected is None:
        verdict = "detecte" if found else "non_detecte"
    elif not expected:
        verdict = "faux_positif" if found else "normal_ok"
    elif not missing:
        verdict = "detecte"
    elif all(r["cooldown"] for r in missing):
        verdict = "cooldown"
    else:
        verdict = "partiel" if len(missing) < len(expected) else "non_detecte"
    return {**run, "verdict": verdict, "lignes": rows, "traces": traces,
            "alertes": alertes, "findings": findings}


def _recent(journaux, run, dtype, cooldown):
    """Vrai si le même agent a déjà déclenché ``dtype`` juste avant : le moteur a dédupliqué la détection."""
    return any(f.get("detection_type") == dtype and 0 <= run["debut_ts"] - event["ts"] < cooldown
               for event in journaux.evenements(agent=run["agent_id"], decision="anormal", limit=200)
               for f in journaux.findings_pour([event["event_id"]]))
