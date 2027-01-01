"""Agent dynamique : il tourne en continu et fait des actions au hasard.

Au début il fait seulement des actions normales (chauffe).
Après il continue, et parfois il lance une attaque.
Tout est noté dans logs/verite_terrain-<agent_id>.jsonl
Les réglages sont dans config/profils_dynamiques.json
"""

import copy
import json
import os
import random
import signal
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agent import SCENARIOS, AgentClient

ROOT = Path(__file__).resolve().parent


def load_profiles(config_dir=None):
    directory = Path(config_dir or os.environ.get("SECRES_CONFIG_DIR") or ROOT / "config")
    with open(directory / "profils_dynamiques.json", encoding="utf-8") as f:
        return json.load(f)


class DynamicAgent:
    def __init__(self, agent_id, secret, server_url, profiles=None, seed=None, overrides=None,
                 truth_dir="logs", sleep=time.sleep, clock=time.time, telemetry=None, verbose=False):
        self.client = AgentClient(agent_id, secret, server_url, "dynamique", telemetry)
        self.client.verbose = verbose
        self.agent_id = agent_id
        self.profiles = profiles or load_profiles()
        self.overrides = overrides or {}
        self.params = {**self.profiles["parametres"], **self.overrides}
        self.rng = random.Random(seed)  # générateur propre à l'agent : reproductible avec une graine
        self.sleep, self.clock = sleep, clock
        self.truth_path = Path(truth_dir) / f"verite_terrain-{agent_id}.jsonl"
        self.truth_path.parent.mkdir(parents=True, exist_ok=True)
        self.role = None
        self.expires_at = 0.0
        self.sent = 0
        self.stopping = False
        self.stats = {"normal": 0, "attaque": 0, "rafales": 0, "sessions": 0}

    #  session
    def open_session(self):
        body = self.client.open_session()
        role = body["agent_role"]
        if role not in self.profiles["roles"]:
            raise RuntimeError(f"aucun profil dynamique pour le rôle '{role}'")
        self.role = role
        # paramètres du rôle (ex. delai_moyen propre au rôle) puis surcharges explicites (env)
        self.params = {**self.profiles["parametres"], **self.profiles["roles"][role].get("parametres", {}),
                       **self.overrides}
        self.expires_at = float(body.get("expires_at", self.clock() + 3600))
        self.stats["sessions"] += 1

    def _session_needs_renewal(self):
        return self.clock() >= self.expires_at - self.params["renouvellement_session_avant_expiration"]

   # generatio,n 
    def _build(self, action):
        event = copy.deepcopy(action["evenement"])
        event.setdefault("acteur", {"role": self.role})  # rôle déclaré = rôle réel (comportement honnête)
        if "quantite" in action:
            low, high = action["quantite"]
            event["quantite"] = self.rng.randint(low, high)
        return event

    def _pick_normal(self):
        actions = self.profiles["roles"][self.role]["normal"]
        return self.rng.choices(actions, weights=[a["poids"] for a in actions])[0]

    def _pick_attack(self):
        attacks = self.profiles["roles"][self.role]["attaques"]
        attack = self.rng.choices(attacks, weights=[a["poids"] for a in attacks])[0]
        events = attack.get("evenements") or SCENARIOS[attack["scenario"]]
        return attack["nom"], [copy.deepcopy(e) for e in events]

    def _next_delay(self):
        return self.rng.expovariate(1.0 / self.params["delai_moyen"])

    
    def _send(self, event, label, phase, attack_name="", burst_id=""):
        if self._session_needs_renewal():
            self.open_session()
        body = self.client.send(event)
        if body and "identity_unverified" in body.get("findings", []):  # jeton refusé : nouvelle session, un seul renvoi
            self.open_session()
            body = self.client.send(event)
        self.sent += 1
        self.stats[label] += 1
        record = {
            "horodatage": datetime.fromtimestamp(self.clock(), timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "agent_id": self.agent_id, "role": self.role, "phase": phase,
            "etiquette": label, "attaque": attack_name, "rafale_id": burst_id,
            "action": event.get("action"), "ressource": f"{event['ressource']['type']}/{event['ressource']['id']}",
            "quantite": event.get("quantite"),
            "event_id": body.get("event_id") if body else None,
            "decision": body.get("decision") if body else "echec_envoi",
            "findings": body.get("findings", []) if body else [],
        }
        with open(self.truth_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        if not self.client.verbose:
            tag = f"ATTAQUE {attack_name}" if label == "attaque" else "normal"
            print(f"[{self.agent_id}] {tag:<32} {record['action']:<16} {record['ressource']:<28} "
                  f"-> {record['decision']} {','.join(record['findings'])}", flush=True)
        return body

    def _done(self, max_events, deadline):
        return self.stopping or (max_events and self.sent >= max_events) or (deadline and self.clock() >= deadline)

    def run(self, max_events=0, duration=0):
        self.open_session()
        deadline = self.clock() + duration if duration else 0
    
        warmup = list(self.profiles["roles"][self.role]["normal"])
        self.rng.shuffle(warmup)
        while len(warmup) < self.params["evenements_chauffe"]:
            warmup.append(self._pick_normal())
        for action in warmup:
            if self._done(max_events, deadline):
                return self.stats
            self._send(self._build(action), "normal", "chauffe")
            self.sleep(self._next_delay())
        # 2) régime continu
        while not self._done(max_events, deadline):
            if self.rng.random() < self.params["taux_attaque"]:
                name, events = self._pick_attack()
                burst_id = uuid.uuid4().hex[:8]
                self.stats["rafales"] += 1
                for event in events:
                    self._send(event, "attaque", "continu", name, burst_id)
                    self.sleep(self.params["delai_attaque"])
            else:
                self._send(self._build(self._pick_normal()), "normal", "continu")
            self.sleep(self._next_delay())
        return self.stats


def _env_overrides():
    overrides = {}
    if os.environ.get("DYN_DELAI_MOYEN"):
        overrides["delai_moyen"] = float(os.environ["DYN_DELAI_MOYEN"])
    if os.environ.get("DYN_TAUX_ATTAQUE"):
        overrides["taux_attaque"] = float(os.environ["DYN_TAUX_ATTAQUE"])
    return overrides


if __name__ == "__main__":
    agent_id = os.environ.get("AGENT_ID", os.environ.get("HOSTNAME", "agent"))
    seed = os.environ.get("DYN_SEED")
    agent = DynamicAgent(
        agent_id, os.environ.get("AGENT_SECRET", ""), os.environ.get("SERVER_URL", "http://server:8000"),
        seed=int(seed) if seed else None, overrides=_env_overrides(),
        truth_dir=os.environ.get("DYN_VERITE_DIR", "logs"), verbose=os.environ.get("DYN_VERBOSE") == "1")

    def _stop(*_):  # docker stop / Ctrl+C : on termine l'événement en cours puis on sort proprement
        agent.stopping = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    time.sleep(float(os.environ.get("AGENT_START_DELAY", "2")))
    try:
        stats = agent.run(max_events=int(os.environ.get("DYN_MAX_EVENTS", "0")),
                          duration=float(os.environ.get("DYN_DURATION", "0")))
    except RuntimeError as exc:
        raise SystemExit(str(exc))
    print(f"[{agent_id}] arrêt : {stats}", flush=True)
