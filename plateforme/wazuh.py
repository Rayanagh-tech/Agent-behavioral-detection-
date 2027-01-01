"""Client en lecture seule de l'indexer Wazuh (OpenSearch) : alertes du groupe ``secres``."""
import base64
import json
import ssl
import urllib.error
import urllib.request


class WazuhIndisponible(Exception):
    pass


def normaliser_alerte(hit):
    src = hit.get("_source", {})
    rule, data = src.get("rule", {}), src.get("data", {})
    return {
        "id": hit.get("_id"), "horodatage": src.get("@timestamp") or src.get("timestamp"),
        "regle": rule.get("id"), "niveau": rule.get("level"), "description": rule.get("description"),
        "groupes": rule.get("groups", []), "mitre": rule.get("mitre", {}).get("id", []),
        "agent_id": data.get("agent_id"), "event_id": data.get("event_id"), "trace_id": data.get("trace_id"),
        "detection_type": data.get("detection_type"), "severite": data.get("severity"),
        "decision": data.get("decision"), "source": str(src.get("location", "")).rsplit("/", 1)[-1],
    }


class WazuhClient:
    def __init__(self, url, user, password, ca_file=None, timeout=5):
        self.url, self.timeout = (url or "").rstrip("/"), timeout
        self._auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self._ssl = ssl.create_default_context(cafile=ca_file or None)
        if not ca_file:  # certificat auto-signé du single-node ; fournir WAZUH_CA_FILE pour le vérifier
            self._ssl.check_hostname = False
            self._ssl.verify_mode = ssl.CERT_NONE

    def _search(self, body):
        if not self.url:
            raise WazuhIndisponible("WAZUH_INDEXER_URL non défini")
        request = urllib.request.Request(
            self.url + "/wazuh-alerts-*/_search?ignore_unavailable=true", data=json.dumps(body).encode(),
            method="POST", headers={"Content-Type": "application/json", "Authorization": self._auth})
        try:
            context = self._ssl if self.url.startswith("https") else None
            with urllib.request.urlopen(request, timeout=self.timeout, context=context) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            detail = "identifiants refusés" if exc.code in (401, 403) else f"HTTP {exc.code}"
            raise WazuhIndisponible(f"indexer Wazuh : {detail}")
        except (OSError, ValueError) as exc:
            raise WazuhIndisponible(f"indexer Wazuh injoignable : {getattr(exc, 'reason', exc)}")

    def alertes(self, agent=None, niveau_min=0, regle=None, limit=100):
        filters = [{"term": {"rule.groups": "secres"}}, {"range": {"rule.level": {"gte": niveau_min}}}]
        if agent:
            filters.append({"term": {"data.agent_id": agent}})
        if regle:
            filters.append({"term": {"rule.id": regle}})
        result = self._search({
            "size": limit, "track_total_hits": True, "sort": [{"timestamp": "desc"}],
            "query": {"bool": {"filter": filters}},
            "aggs": {"regles": {"terms": {"field": "rule.id", "size": 30},
                                "aggs": {"niveau": {"max": {"field": "rule.level"}}}}}})
        buckets = result.get("aggregations", {}).get("regles", {}).get("buckets", [])
        return {"total": result["hits"]["total"]["value"],
                "regles": [{"regle": b["key"], "nombre": b["doc_count"], "niveau": int(b["niveau"]["value"] or 0)}
                           for b in buckets],
                "alertes": [normaliser_alerte(h) for h in result["hits"]["hits"]]}

    def alertes_pour(self, event_ids):
        event_ids = list(dict.fromkeys(event_ids))
        if not event_ids:
            return []
        result = self._search({
            "size": 500, "sort": [{"timestamp": "asc"}],
            "query": {"bool": {"filter": [{"term": {"rule.groups": "secres"}},
                                          {"terms": {"data.event_id": event_ids}}]}}})
        return [normaliser_alerte(h) for h in result["hits"]["hits"]]
