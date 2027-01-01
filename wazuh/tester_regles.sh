#!/usr/bin/env bash
# Rejoue chaque ligne d'exemple dans wazuh-logtest (une session par ligne, pour que la
# corrélation 100150 ne se déclenche pas entre exemples) et affiche la règle finale.
# Usage : ./wazuh/tester_regles.sh [nom_du_conteneur_manager]
set -euo pipefail
MANAGER="${1:-single-node-wazuh.manager-1}"
DIR="$(cd "$(dirname "$0")" && pwd)/exemples"
printf "%-32s %-8s %-6s %s\n" "LIGNE" "REGLE" "NIVEAU" "DESCRIPTION"
cat "$DIR/evenements.jsonl" "$DIR/findings.jsonl" | while IFS= read -r line; do
  label=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("detection_type") or "evenement " + d.get("decision", "?"))' "$line")
  phase3=$(printf '%s\n' "$line" | docker exec -i "$MANAGER" /var/ossec/bin/wazuh-logtest 2>&1 | sed -n '/Phase 3/,$p')
  id=$(grep -m1 -oP "^\s*id: '\K[0-9]+" <<<"$phase3" || echo "aucune")
  level=$(grep -m1 -oP "^\s*level: '\K[0-9]+" <<<"$phase3" || echo "-")
  desc=$(grep -m1 -oP "^\s*description: '\K[^']*" <<<"$phase3" || echo "-")
  printf "%-32s %-8s %-6s %s\n" "$label" "$id" "$level" "$desc"
done
