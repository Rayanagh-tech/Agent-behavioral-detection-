"""Validation des champs envoyés par les agents et contexte recopié dans les détections."""
import json

import pytest

from conftest import secret_of
from secres.events import INVALID

XSS = "<img src=x onerror=alert(1)>"
BASE = {"type_evenement": "acces_donnees", "action": "lecture", "ressource": {"type": "jeu_donnees", "id": "credit"},
        "acteur": {"role": "credit"}, "quantite": 1}


@pytest.fixture
def send(app, tmp_path):
    _, session = app.open_session({"agent_id": "bon-agent", "credential": secret_of("bon-agent")}, {}, "ip")

    def _send(**changes):
        _, body = app.handle_event({**BASE, **changes}, {"X-Session-Token": session["token"]}, "ip")
        line = (tmp_path / "evenements.jsonl").read_text(encoding="utf-8").splitlines()[-1]
        return body, json.loads(line), app.list_findings(limit=20)
    return _send


@pytest.mark.parametrize("field, changes", [
    ("ressource.id", {"ressource": {"type": "jeu_donnees", "id": XSS}}),
    ("ressource.type", {"ressource": {"type": XSS, "id": "credit"}}),
    ("action", {"action": XSS}), ("type_evenement", {"type_evenement": XSS}), ("outil", {"outil": XSS}),
    ("acteur.role", {"acteur": {"role": XSS}}), ("etiquette_scenario", {"etiquette_scenario": XSS}),
    ("agent_id", {"agent_id": XSS}), ("session_id", {"session_id": XSS}), ("trace_id", {"trace_id": XSS}),
    ("horodatage_evenement", {"horodatage_evenement": XSS}), ("ressource", {"ressource": XSS}),
    ("ressource.id", {"ressource": {"type": "jeu_donnees", "id": {"x": XSS}}}),
    ("ressource.id", {"ressource": {"type": "jeu_donnees", "id": "credit\n"}}),
    ("ressource.id", {"ressource": {"type": "jeu_donnees", "id": "a" * 129}}),
    ("approbation.approuvee", {"approbation": {"requise": True, "approuvee": XSS}}),
])
def test_valeur_dangereuse_refusee_tracee_et_jamais_journalisee(send, tmp_path, field, changes):
    body, _, findings = send(**changes)
    assert body["decision"] == "refuser" and "invalid_field_value" in body["findings"]
    found = next(f for f in findings if f["detection_type"] == "invalid_field_value")
    assert found["evidence"]["invalid_fields"] == [field]
    for name in ("evenements.jsonl", "findings.jsonl"):
        assert "<img" not in (tmp_path / name).read_text(encoding="utf-8")


def test_champs_inconnus_retires_du_journal(send):
    body, line, _ = send(finding_id="faux", detection_type=XSS, rule={"level": 0}, token="secret")
    assert body["decision"] == "autoriser"
    assert line["champs_ignores"] == 4
    assert not {"finding_id", "detection_type", "rule", "token"} & set(line)


def test_evenement_normal_inchange(send):
    body, line, _ = send(horodatage_evenement="2027-01-01T10:00:00.000+00:00")
    assert body["decision"] == "autoriser" and INVALID not in json.dumps(line) and "champs_ignores" not in line
    assert {k: line[k] for k in BASE} == BASE


def test_detection_contient_action_ressource_decision(send):
    _, _, findings = send(ressource={"type": "jeu_donnees", "id": "rh"})
    assert (findings[0]["action"], findings[0]["decision"]) == ("lecture", "refuser")
    assert findings[0]["ressource"] == {"type": "jeu_donnees", "id": "rh"}


@pytest.mark.parametrize("bad", [float("inf"), float("nan"), "x"])
def test_quantite_non_finie_refusee(send, bad):
    with pytest.raises(ValueError):
        send(quantite=bad)


def test_event_id_avec_saut_de_ligne_refuse(send):
    with pytest.raises(ValueError):
        send(event_id="abc\n")
