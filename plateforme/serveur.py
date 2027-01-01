"""Serveur HTTP de la plateforme SecRes (API JSON + interface web).

  GET  /api/etat                       état des sources (serveur SecRes, journaux, Wazuh)
  GET  /api/synthese[?minutes=]        activité et détections sur une période
  GET  /api/agents, /api/agents/<id>   inventaire, comportements, droits, profil appris
  GET  /api/evenements[?agent=&decision=&q=&limit=], /api/evenements/<event_id>   dossier d'investigation
  GET  /api/traces[?agent=&erreur=1&q=&limit=], /api/traces/<trace_id>
  GET  /api/alertes[?agent=&niveau=&regle=&limit=]   alertes Wazuh
  GET  /api/scenarios, /api/simulations, /api/simulations/<id>
  POST /api/simulations                lance une attaque simulée

Pas d'authentification : à n'exposer que sur la machine locale (voir docker-compose.yml). Les contrôles
d'hôte et d'origine empêchent un site web ouvert dans le navigateur d'utiliser cette API.
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import URLError
from urllib.parse import parse_qs, quote, unquote, urlparse

from secres.config import load_access_control, load_detection_config, load_json
from secres.identity import AgentRegistry

from .journaux import Journaux
from .simulation import Simulateur, SimulationInvalide, evaluer
from .wazuh import WazuhClient, WazuhIndisponible

STATIC = Path(__file__).resolve().parent / "static"
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
         "/style.css": ("style.css", "text/css")}
MAX_BODY_BYTES = 16 * 1024


class Plateforme:
    def __init__(self, log_dir, server_url, wazuh, config_dir=None, admin_token=None, dashboard_url="", **sim):
        self.registry = AgentRegistry(load_json("agents.json", config_dir)["agents"])
        self.acl, self.detection = load_access_control(config_dir), load_detection_config(config_dir)
        self.server_url, self.admin_token = server_url.rstrip("/"), admin_token
        self.wazuh, self.dashboard_url = wazuh, dashboard_url
        self.log_dir = Path(log_dir)
        self.journaux = Journaux(log_dir)
        self.simulateur = Simulateur(self.server_url, self.registry, log_dir, **sim)

    # ------------------------------------------------------------------ sources
    def _serveur(self, path):
        headers = {"Authorization": "Bearer " + self.admin_token} if self.admin_token else {}
        request = urllib.request.Request(self.server_url + path, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return json.load(response)
        except (URLError, OSError, ValueError):
            return None

    def _alertes_pour(self, event_ids):
        try:
            return self.wazuh.alertes_pour(event_ids), None
        except WazuhIndisponible as exc:
            return None, str(exc)

    def etat(self):
        self.journaux.refresh()
        try:
            wazuh = {"ok": True, "detail": f"{self.wazuh.alertes(limit=0)['total']} alertes"}
        except WazuhIndisponible as exc:
            wazuh = {"ok": False, "detail": str(exc)}
        server_ok = (self._serveur("/health") or {}).get("status") == "ok"
        return {"serveur": {"ok": server_ok, "detail": "en ligne" if server_ok else "injoignable"},
                "opentelemetry": {"ok": bool(self.journaux.traces), "detail": f"{len(self.journaux.traces)} traces"},
                "wazuh": wazuh, "dashboard_wazuh": self.dashboard_url}

    # ------------------------------------------------------------------ agents
    def _agent(self, agent_id, stats):
        record, s = self.registry.get(agent_id), stats.get(agent_id, {})
        decisions = s.get("decisions", {})
        return {"agent_id": agent_id, "nom": record.display_name if record else "Identité non vérifiée",
                "role": record.role if record else None, "enregistre": record is not None,
                "evenements": s.get("evenements", 0), "normaux": decisions.get("autoriser", 0),
                "alertes": decisions.get("alerte", 0), "refus": decisions.get("refuser", 0),
                "detections": s.get("detections", {}), "dernier_ts": s.get("dernier_ts", 0),
                "derniere_detection_ts": s.get("derniere_detection_ts", 0),
                "severite_recente": s.get("severite_recente")}

    def agents(self):
        stats = self.journaux.stats_agents()
        ids = self.registry.agent_ids() + [a for a in stats if self.registry.get(a) is None]
        return [self._agent(a, stats) for a in ids]

    def agent(self, agent_id):
        stats = self.journaux.stats_agents()
        record = self.registry.get(agent_id)
        if record is None and agent_id not in stats:
            return None
        rights = [f"{rtype}/{rid}" for rtype, entries in self.acl.items() for rid, roles in entries.items()
                  if record and record.role in roles]
        s = stats.get(agent_id, {})
        return {**self._agent(agent_id, stats), "droits": rights, "comportements": s.get("comportements", []),
                "ips": s.get("ips", []),
                "profil": self._serveur(f"/agents/{quote(agent_id, safe='')}/profile") if record else None}

    # ------------------------------------------------------------------ investigation
    def dossier(self, event_id):
        case = self.journaux.evenement(event_id)
        if case is None:
            return None
        alerts, error = self._alertes_pour([event_id])
        return {**case, "trace": self.journaux.trace(case["evenement"]["trace_id"]),
                "alertes": alerts, "erreur_wazuh": error}

    def simulation(self, run_id):
        run = self.simulateur.obtenir(run_id)
        if run is None:
            return None
        self.journaux.refresh(force=True)
        alerts, error = self._alertes_pour([e["event_id"] for e in run["envois"]])
        return {**evaluer(run, self.journaux, alerts, self.detection["cooldown_seconds"]), "erreur_wazuh": error}

    def options(self):
        level1 = self.detection["level1"]
        return {"scenarios": self.simulateur.catalogue(),
                "operations": level1["valid_operations"],
                "ressources": [{"type": t, "id": i} for t, entries in self.acl.items() for i in entries],
                "roles": sorted({r for entries in self.acl.values() for roles in entries.values() for r in roles}),
                "agents": [{"agent_id": a, "role": self.registry.get(a).role} for a in self.registry.agent_ids()],
                "cooldown": self.detection["cooldown_seconds"]}


def _entier(query, key, default, low, high):
    try:
        return max(low, min(high, int(query.get(key, default))))
    except ValueError:
        raise SimulationInvalide(f"{key} invalide")


def make_handler(app, allowed_hosts):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, value, status=200):
            self._send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json")

        def _trusted(self):
            """Refuse les hôtes inconnus (DNS rebinding) et les requêtes venant d'un autre site (CSRF)."""
            host = self.headers.get("Host", "")
            if urlparse("//" + host).hostname not in allowed_hosts:
                return False
            origin = self.headers.get("Origin")
            return origin is None or urlparse(origin).netloc == host

        def do_GET(self):
            self._handle(self._get)

        def do_POST(self):
            self._handle(self._post)

        def _handle(self, route):
            if not self._trusted():
                return self._json({"error": "hote_ou_origine_refuse"}, 403)
            try:
                result = route()
            except WazuhIndisponible as exc:
                return self._json({"error": str(exc)}, 502)
            except (SimulationInvalide, json.JSONDecodeError, UnicodeDecodeError) as exc:
                return self._json({"error": str(exc)}, 400)
            if result is not None:
                self._json(result)
            elif not self._done:
                self._json({"error": "introuvable"}, 404)

        _done = False

        def _get(self):
            url = urlparse(self.path)
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            path = url.path
            if path in FILES:
                name, ctype = FILES[path]
                self._send(200, (STATIC / name).read_bytes(), ctype)
                self._done = True
                return None
            limit = _entier(query, "limit", 100, 1, 500)
            agent, search = query.get("agent"), query.get("q")
            simple = {
                "/api/etat": app.etat,
                "/api/synthese": lambda: app.journaux.synthese(_entier(query, "minutes", 60, 10, 10080)),
                "/api/agents": lambda: {"agents": app.agents()},
                "/api/evenements": lambda: {"evenements": app.journaux.evenements(
                    agent, query.get("decision"), search, limit)},
                "/api/traces": lambda: {"traces": app.journaux.liste_traces(
                    agent, query.get("erreur") == "1", search, limit)},
                "/api/alertes": lambda: app.wazuh.alertes(
                    agent, _entier(query, "niveau", 0, 0, 16), query.get("regle"), limit),
                "/api/scenarios": app.options,
                "/api/simulations": lambda: {"simulations": app.simulateur.lister(limit)},
            }
            if path in simple:
                return simple[path]()
            for prefix, lookup in (("/api/agents/", app.agent), ("/api/evenements/", app.dossier),
                                   ("/api/traces/", app.journaux.trace), ("/api/simulations/", app.simulation)):
                if path.startswith(prefix):
                    return lookup(unquote(path[len(prefix):]))
            return None

        def _post(self):
            if self.path != "/api/simulations":
                return None
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                raise SimulationInvalide("Content-Type application/json obligatoire")
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or not 0 < int(length) <= MAX_BODY_BYTES:
                raise SimulationInvalide("taille de corps invalide")
            return app.simulateur.lancer(json.loads(self.rfile.read(int(length))))

        def log_message(self, fmt, *args):
            if self.command != "GET":  # l'interface interroge l'API en continu : on ne journalise que les actions
                print("HTTP " + (fmt % args), flush=True)

    return Handler


def make_server(app, host="127.0.0.1", port=8080, allowed_hosts=("localhost", "127.0.0.1")):
    return ThreadingHTTPServer((host, port), make_handler(app, set(allowed_hosts)))


def build_from_env(env=os.environ):
    wazuh = WazuhClient(env.get("WAZUH_INDEXER_URL", ""), env.get("WAZUH_INDEXER_USER", ""),
                        env.get("WAZUH_INDEXER_PASSWORD", ""), env.get("WAZUH_CA_FILE"))
    return Plateforme(env.get("SECRES_LOG_DIR", "logs"), env.get("SERVER_URL", "http://127.0.0.1:8000"), wazuh,
                      config_dir=env.get("SECRES_CONFIG_DIR"), admin_token=env.get("SECRES_ADMIN_TOKEN"),
                      dashboard_url=env.get("WAZUH_DASHBOARD_URL", ""),
                      secret_template=env.get("SIM_SECRET_TEMPLATE", "demo-secret-{agent_id}"))


if __name__ == "__main__":
    hosts = ["localhost", "127.0.0.1"] + [h for h in os.environ.get("PLATEFORME_HOTES", "").split(",") if h]
    bind, port = os.environ.get("PLATEFORME_BIND", "127.0.0.1"), int(os.environ.get("PORT", "8080"))
    print(f"Plateforme SecRes : http://localhost:{port}", flush=True)
    make_server(build_from_env(), bind, port, hosts).serve_forever()
