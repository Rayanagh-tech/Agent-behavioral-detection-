"""Mesure la qualité de la détection à partir de la vérité terrain des agents dynamiques.

Lit logs/verite_terrain-*.jsonl (écrit par agent_dynamique.py) et calcule :
- par rafale d'attaque : détectée si au moins un de ses événements a produit un finding ;
- par événement normal : faux positif s'il a produit un finding, sauf s'il suit une attaque de
  moins de --grace secondes (résidu des fenêtres de temps N2, compté à part).

Usage : python tools/evaluer_detection.py [--log-dir logs] [--grace 300] [--json]
"""
import argparse
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path


def _ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def load(log_dir):
    records = []
    for path in sorted(Path(log_dir).glob("verite_terrain-*.jsonl")):
        with open(path, encoding="utf-8") as f:
            records.extend(json.loads(line) for line in f if line.strip())
    return records


def evaluate(records, grace=300):
    bursts = defaultdict(list)
    for r in records:
        if r["etiquette"] == "attaque":
            bursts[r["rafale_id"]].append(r)
    per_attack = defaultdict(lambda: {"rafales": 0, "detectees": 0, "findings": defaultdict(int)})
    for events in bursts.values():
        stats = per_attack[events[0]["attaque"]]
        stats["rafales"] += 1
        found = [c for e in events for c in e["findings"]]
        if found:
            stats["detectees"] += 1
        for code in set(found):
            stats["findings"][code] += 1

    last_attack = {}
    normal = {"total": 0, "faux_positifs": 0, "residus": 0, "chauffe_fp": 0}
    fp_codes = defaultdict(int)
    for r in sorted(records, key=lambda r: r["horodatage"]):
        t = _ts(r["horodatage"])
        if r["etiquette"] == "attaque":
            last_attack[r["agent_id"]] = t
            continue
        normal["total"] += 1
        if not r["findings"]:
            continue
        if r["agent_id"] in last_attack and t - last_attack[r["agent_id"]] <= grace:
            normal["residus"] += 1
            continue
        normal["faux_positifs"] += 1
        normal["chauffe_fp"] += r["phase"] == "chauffe"
        for code in r["findings"]:
            fp_codes[code] += 1

    total_bursts = sum(s["rafales"] for s in per_attack.values())
    detected = sum(s["detectees"] for s in per_attack.values())
    return {
        "evenements": len(records),
        "rafales_attaque": total_bursts,
        "taux_detection": round(detected / total_bursts, 3) if total_bursts else None,
        "taux_faux_positifs": round(normal["faux_positifs"] / normal["total"], 4) if normal["total"] else None,
        "par_attaque": {k: {**v, "findings": dict(v["findings"])} for k, v in sorted(per_attack.items())},
        "normal": normal,
        "faux_positifs_par_type": dict(fp_codes),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log-dir", default="logs")
    parser.add_argument("--grace", type=float, default=300, help="secondes après une attaque où un finding n'est pas compté FP")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = evaluate(load(args.log_dir), args.grace)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    print(f"Événements : {result['evenements']}   rafales d'attaque : {result['rafales_attaque']}")
    print(f"Taux de détection (rafales) : {result['taux_detection']}")
    print(f"Taux de faux positifs (événements normaux) : {result['taux_faux_positifs']}  {result['normal']}")
    print("\nPar attaque :")
    for name, s in result["par_attaque"].items():
        print(f"  {name:<26} {s['detectees']}/{s['rafales']} détectées   {s['findings']}")
    if result["faux_positifs_par_type"]:
        print(f"\nFaux positifs par type : {result['faux_positifs_par_type']}")


if __name__ == "__main__":
    main()
