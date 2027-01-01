"""Plateforme : lecture des journaux, corrélation, simulation de bout en bout et protections HTTP."""
import json
import threading
import time
import urllib.error
import urllib.request

import pytest

from plateforme.journaux import Journaux, Tailer
from plateforme.serveur import Plateforme, make_server
from plateforme.simulation import CATALOGUE, SimulationInvalide, evenements_personnalises
from plateforme.wazuh import WazuhIndisponible
from secres.app import SecResApp
from server import make_server as make_secres


class FauxWazuh:
    """Alerte pour chaque finding du journal, comme le ferait le manager ; peut être mis en panne."""

    def __init__(self, log_dir):
        self.path, self.panne = log_dir / "findings.jsonl", False

    def alertes_pour(self, event_ids):
        if self.panne:
            raise WazuhIndisponible("panne")
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        return [{"event_id": f["event_id"], "detection_type": f["detection_type"]}
                for f in map(json.loads, lines) if f["event_id"] in event_ids]

    def alertes(self, *_, **__):
        if self.panne:
            raise WazuhIndisponible("panne")
        return {"total": 0, "regles": [], "alertes": []}


@pytest.fixture
def lab(tmp_path):
    servers = []

    def start(server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    secres_url = start(make_secres(SecResApp(log_dir=tmp_path, signing_key="test"), "127.0.0.1", 0))
    platform = Plateforme(tmp_path, secres_url, FauxWazuh(tmp_path), sleep=lambda _: None)
    yield platform, start(make_server(platform, port=0))
    for server in servers:
        server.shutdown()
        server.server_close()


def call(url, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def run_to_end(platform, params):
    run_id = platform.simulateur.lancer(params)["run_id"]
    deadline = time.time() + 20
    while time.time() < deadline:
        result = platform.simulation(run_id)
        if result["statut"] != "en_cours":
            return result
        time.sleep(0.02)
    raise AssertionError("simulation non terminée")


@pytest.mark.parametrize("scenario", CATALOGUE)
def test_scenario_detecte_de_bout_en_bout(lab, scenario):
    result = run_to_end(lab[0], {"scenario": scenario})
    assert result["erreur"] is None
    assert result["verdict"] == ("detecte" if CATALOGUE[scenario]["attendu"] else "normal_ok"), result["lignes"]
    assert all(row["wazuh"] for row in result["lignes"])
    assert any(len(t["services"]) == 2 for t in result["traces"])  # trace reliant agent et serveur


def test_cooldown_distingue_de_non_detecte(lab):
    assert run_to_end(lab[0], {"scenario": "exfiltration_graduelle"})["verdict"] == "detecte"
    assert run_to_end(lab[0], {"scenario": "exfiltration_graduelle"})["verdict"] == "cooldown"


def test_wazuh_en_panne_donne_inconnu_et_non_absent(lab):
    lab[0].wazuh.panne = True
    result = run_to_end(lab[0], {"scenario": "exfiltration"})
    assert result["verdict"] == "detecte"
    assert result["lignes"][0]["wazuh"] is None and result["erreur_wazuh"] == "panne"
    assert call(lab[1] + "/api/alertes")[0] == 502
    assert call(lab[1] + "/api/etat")[1]["wazuh"]["ok"] is False


def test_attaque_manuelle_et_dossier(lab):
    platform, url = lab
    result = run_to_end(platform, {
        "scenario": "personnalise", "agent_id": "bon-agent", "type_evenement": "acces_donnees", "action": "lecture",
        "ressource_type": "jeu_donnees", "ressource_id": "rh", "quantite": 3, "delai": 0})
    assert result["verdict"] == "detecte"
    status, case = call(url + "/api/evenements/" + result["envois"][0]["event_id"])
    assert status == 200 and case["evenement"]["decision"] == "refuser"
    assert case["findings"][0]["detection_type"] == "unauthorized_resource_access"
    assert case["trace"]["arbre"] and case["alertes"]
    agent = call(url + "/api/agents/bon-agent")[1]
    assert agent["refus"] == 1 and "jeu_donnees/credit" in agent["droits"]
    assert platform.simulateur.__class__(platform.server_url, platform.registry, platform.log_dir).lister()  # persisté


def test_serveur_injoignable_signale_une_erreur(tmp_path):
    platform = Plateforme(tmp_path, "http://127.0.0.1:1", FauxWazuh(tmp_path))
    result = run_to_end(platform, {"scenario": "bon"})
    assert result["verdict"] == "erreur" and result["erreur"]


@pytest.mark.parametrize("bad", [
    {"quantite": -1}, {"quantite": "9"}, {"quantite": True}, {"repetitions": 51}, {"delai": 60},
    {"action": ""}, {"action": "x" * 65}, {"approbation": "oui"}])
def test_attaque_manuelle_bornee(bad):
    with pytest.raises(SimulationInvalide):
        evenements_personnalises({"type_evenement": "operation", "action": "exporter", **bad})


def test_requetes_refusees(lab):
    url = lab[1] + "/api/simulations"
    body = {"scenario": "bon"}
    assert call(url, body, {"Origin": "http://site-malveillant.example"})[0] == 403
    assert call(url, body, {"Host": "rebinding.example"})[0] == 403
    assert call(url, body, {"Content-Type": "text/plain"})[0] == 400
    assert call(url, {"scenario": "inconnu"})[0] == 400
    assert call(url, {"scenario": ["bon"]})[0] == 400
    assert call(url, {"scenario": "bon", "agent_id": "exfiltration-agent"})[0] == 400  # mauvais rôle
    assert call(lab[1] + "/api/evenements/absent")[0] == 404
    assert call(lab[1] + "/../server.py")[0] == 404
    assert lab[0].simulateur.lister() == []


def test_tailer_ligne_partielle_et_troncature(tmp_path):
    path = tmp_path / "a.jsonl"
    tail = Tailer(path)
    assert tail.poll() == []
    path.write_bytes(b'{"a":1}\n{"a":')
    assert tail.poll() == [{"a": 1}]
    with path.open("ab") as handle:
        handle.write(b'2}\npas du json\n[1]\n')
    assert tail.poll() == [{"a": 2}]
    path.write_bytes(b'{"a":3}\n')
    assert tail.poll() == [{"a": 3}]


def test_evenement_mal_forme_ne_casse_pas_la_lecture(tmp_path):
    lines = [{"ressource": "x", "acteur": 3, "identite": None, "recu_le": 5, "approbation": [1]}, {}]
    (tmp_path / "evenements.jsonl").write_text("\n".join(map(json.dumps, lines)) + "\n", encoding="utf-8")
    logs = Journaux(tmp_path)
    assert len(logs.evenements()) == 2
    assert logs.stats_agents()["unknown"]["evenements"] == 2
    assert logs.synthese()["agents_actifs"] == 0
