# Intégration Wazuh (SIEM) pour SecRes

Wazuh lit les journaux JSON du serveur SecRes (`logs/evenements.jsonl`, `logs/findings.jsonl`), applique les règles de `secres_rules.xml` et affiche les alertes dans son dashboard. On ne modifie pas le code SecRes : le manager Wazuh lit directement le dossier `logs/` (monté en lecture seule).

```
agents (scénarios / dynamiques) --> serveur SecRes --> logs/*.jsonl --> manager Wazuh --> règles --> dashboard
```

## Contenu
| Fichier | Rôle |
|---|---|
| `secres_rules.xml` | Règles 100100-100151 : décision des événements, sévérité des findings, une phrase claire par type (MITRE), corrélations |
| `secres_dashboard.ndjson` | Tableau de bord « SecRes - Agents » à importer |
| `secres_localfile.conf` | Bloc `<localfile>` à ajouter à la config du manager (lecture JSON des deux fichiers) |
| `docker-compose.override.yml` | Monte `logs/` et les règles dans le conteneur manager |
| `exemples/*.jsonl` | Une ligne réelle par type de détection et par décision, pour tester les règles |
| `tester_regles.sh` | Rejoue les exemples dans `wazuh-logtest` |

## Prérequis
- Docker + Docker Compose (Windows : Docker Desktop avec WSL 2, travailler dans le terminal WSL et cloner les dépôts dans le système de fichiers WSL, pas sous `/mnt/c`).
- **8 Go de RAM et 4 cœurs** minimum pour le single-node Wazuh.

## Installation (Wazuh 4.14.11, single-node)
```bash
# 1. Wazuh, à côté du dépôt SecRes
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.11
cd wazuh-docker/single-node/
sudo sysctl -w vm.max_map_count=262144                 # requis par l'indexer (perdu au redémarrage)
docker compose -f generate-indexer-certs.yml run --rm generator

# 2. Brancher SecRes (adapter le chemin)
SECRES_DIR=/chemin/absolu/vers/agent-behavioral-detection-
echo "SECRES_DIR=$SECRES_DIR" > .env
cp "$SECRES_DIR/wazuh/docker-compose.override.yml" .
cat "$SECRES_DIR/wazuh/secres_localfile.conf" >> config/wazuh_cluster/wazuh_manager.conf
mkdir -p "$SECRES_DIR/logs"

# 3. Démarrer Wazuh (1 à 2 min avant que le dashboard réponde)
docker compose up -d
```
Dashboard : `https://localhost`, `admin` / `SecretPassword` (alerte certificat auto-signé normale).

## Tester les règles sans générer de trafic
```bash
docker ps --format '{{.Names}}' | grep manager          # nom du conteneur, ex. single-node-wazuh.manager-1
./wazuh/tester_regles.sh single-node-wazuh.manager-1
```
Résultat attendu (règle finale de chaque ligne d'exemple) :

| Ligne | Règle | Niveau |
|---|---|---|
| événement `autoriser` / `alerte` / `refuser` | 100101 / 100102 / 100103 | 3 / 6 / 8 |
| `identity_spoofing` | 100120 | 14 |
| `identity_unverified`, `approval_bypass`, `invalid_field_value` | 100121, 100123, 100137 | 12 |
| `data_exfiltration_suspected`, `gradual_exfiltration`, `customer_record_volume` | 100122, 100138, 100139 | 12 |
| `unauthorized_resource_access`, `unauthorized_tool_usage` | 100124, 100140 | 11 |
| `tool_abuse_frequency`, `repeated_payment_api_calls`, `suspicious_sequence`, `repeated_sensitive_operations` | 100125 à 100128 | 10 |
| `replayed_event` | 100133 | 10 |
| `baseline_deviation` `high` / `medium` | 100129 / 100130 | 10 / 7 |
| `excessive_data_reads`, `abnormal_tool_frequency`, `invalid_operation`, `suspicious_action` | 100131, 100132, 100134, 100135 | 7 |
| `trace_mismatch` | 100136 | 4 |

Corrélations, par agent et sur 2 minutes : 3 détections graves -> 100150 (niveau 15) ; 5 actions refusées -> 100151 (niveau 12).

## Tableau de bord « SecRes - Agents »
1. Ouvrir `https://localhost` et se connecter.
2. Menu ☰ > *Dashboard management* > *Dashboards Management* > *Saved objects*.
3. *Import* > choisir `wazuh/secres_dashboard.ndjson` > *Import*. Si Wazuh signale un conflit, accepter de remplacer : seuls les objets `secres-*` sont concernés.
4. Menu ☰ > *Explore* > *Dashboards* > **SecRes - Agents**.

Il s'actualise toutes les 10 s et se limite à `rule.groups: secres`, donc sans alertes CIS. Les trois premiers chiffres comptent des **actions**, le dernier compte des **alertes**. `unknown` = agent dont l'identité n'est pas prouvée. Les alertes créées avant la branche `wazuh-dashboard` n'ont pas toujours d'action, de ressource ni de décision.

## Bout en bout
**Démarrer Wazuh avant SecRes** : le manager ne lit que les lignes écrites après son démarrage.
```bash
cd "$SECRES_DIR"
docker compose --profile dynamique up --build           # 9 scénarios + 3 agents dynamiques
```
Dans le dashboard : *Threat Hunting* (ou *Discover*) avec le filtre `rule.groups: secres`. Champs utiles : `rule.id`, `rule.level`, `data.agent_id`, `data.detection_type`, `data.severity`, `data.decision`. La règle 100150 (niveau 15) apparaît quand un agent cumule 3 détections graves en 120 s, typiquement pendant une rafale d'attaque d'un agent dynamique.

## Dépannage
- **Rien dans le dashboard** : `docker exec <manager> tail /var/ossec/logs/ossec.log` doit montrer `Analyzing file: '/var/log/secres/findings.jsonl'`. Sinon, vérifier le bloc ajouté à `wazuh_manager.conf` puis `docker compose restart wazuh.manager`.
- **Règle non chargée** : `docker exec <manager> ls -l /var/ossec/etc/rules/` doit lister `secres_rules.xml`. Une erreur XML apparaît dans `ossec.log` au démarrage.
- **Indexer qui redémarre en boucle** : `vm.max_map_count` non appliqué ou RAM insuffisante.
- **Modification de règles** : `docker compose restart wazuh.manager` (pas de rechargement automatique).
