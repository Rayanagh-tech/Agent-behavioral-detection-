"""Tests des agents dynamiques : reproductibilité, chauffe, détection des rafales, renouvellement de session."""
import contextlib
import io
import json

import pytest

from agent_dynamique import DynamicAgent, load_profiles
from conftest import secret_of
from secres.telemetry import Telemetry
from tools.evaluer_detection import evaluate, load

DYN_AGENTS = ["dyn-credit-agent", "dyn-assistance-agent", "dyn-facturation-agent"]


def run_agent(http_server, clock, tmp_path, agent_id, seed=1, max_events=100, **overrides):
    url, _ = http_server
    agent = DynamicAgent(agent_id, secret_of(agent_id), url, seed=seed, overrides=overrides,
                         truth_dir=tmp_path / "verite", sleep=clock.advance, clock=clock,
                         telemetry=Telemetry(f"agent-{agent_id}"))
    with contextlib.redirect_stdout(io.StringIO()):
        agent.run(max_events=max_events)
    with open(agent.truth_path, encoding="utf-8") as f:
        return agent, [json.loads(line) for line in f]


def _signature(records):
    return [(r["etiquette"], r["attaque"], r["action"], r["ressource"], r["quantite"]) for r in records]


def test_same_seed_gives_same_sequence(tmp_path, clock, http_server):
    _, first = run_agent(http_server, clock, tmp_path / "a", "dyn-credit-agent", seed=7, max_events=80, taux_attaque=0.2)
    _, second = run_agent(http_server, clock, tmp_path / "b", "dyn-credit-agent", seed=7, max_events=80, taux_attaque=0.2)
    assert _signature(first) == _signature(second)
    _, other = run_agent(http_server, clock, tmp_path / "c", "dyn-credit-agent", seed=8, max_events=80, taux_attaque=0.2)
    assert _signature(other) != _signature(first)


@pytest.mark.parametrize("agent_id", DYN_AGENTS)
def test_warmup_is_clean_and_covers_every_normal_action(tmp_path, clock, http_server, agent_id):
    agent, records = run_agent(http_server, clock, tmp_path, agent_id, max_events=25)
    warmup = [r for r in records if r["phase"] == "chauffe"]
    assert len(warmup) == load_profiles()["parametres"]["evenements_chauffe"]
    assert all(r["etiquette"] == "normal" and r["decision"] == "autoriser" and not r["findings"] for r in warmup)
    expected = {a["evenement"]["action"] for a in load_profiles()["roles"][agent.role]["normal"]}
    assert {r["action"] for r in warmup} == expected


@pytest.mark.parametrize("agent_id", DYN_AGENTS)
def test_every_attack_burst_is_detected(tmp_path, clock, http_server, agent_id):
    _, records = run_agent(http_server, clock, tmp_path, agent_id, max_events=250, taux_attaque=0.1)
    result = evaluate(records)
    assert result["rafales_attaque"] >= 5
    # >= 0.9 et non 1.0 : deux rafales N2/N3 du même type à moins de cooldown_seconds (60 s)
    # l'une de l'autre -> la seconde est masquée par l'anti-inondation (limite connue du moteur)
    assert result["taux_detection"] >= 0.9
    assert result["taux_faux_positifs"] <= 0.05


def test_session_is_renewed_before_token_expiry(tmp_path, clock, http_server):
    agent, records = run_agent(http_server, clock, tmp_path, "dyn-credit-agent", max_events=500, taux_attaque=0)
    assert agent.stats["sessions"] >= 2  # 500 événements x ~10 s > durée de vie du jeton (3600 s)
    assert not any("identity_unverified" in r["findings"] for r in records)


def test_evaluator_separates_false_positives_from_window_residue(tmp_path):
    rows = [
        {"horodatage": "2026-01-01T00:00:00.000Z", "agent_id": "a", "phase": "continu", "etiquette": "attaque",
         "attaque": "x", "rafale_id": "r1", "findings": ["gradual_exfiltration"]},
        {"horodatage": "2026-01-01T00:01:00.000Z", "agent_id": "a", "phase": "continu", "etiquette": "normal",
         "attaque": "", "rafale_id": "", "findings": ["gradual_exfiltration"]},   # 60 s après : résidu
        {"horodatage": "2026-01-01T01:00:00.000Z", "agent_id": "a", "phase": "continu", "etiquette": "normal",
         "attaque": "", "rafale_id": "", "findings": ["excessive_data_reads"]},   # 1 h après : faux positif
    ]
    (tmp_path / "verite_terrain-a.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    result = evaluate(load(tmp_path), grace=300)
    assert result["taux_detection"] == 1.0
    assert result["normal"] == {"total": 2, "faux_positifs": 1, "residus": 1, "chauffe_fp": 0}
