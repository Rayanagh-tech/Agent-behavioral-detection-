"""Événement standardisé consommé par la télémétrie et par le moteur de détection."""
import math
import re
import time
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

ID_PATTERN = re.compile(r"[A-Za-z0-9._:\-]{1,128}")
TIME_PATTERN = re.compile(r"[A-Za-z0-9._:+\-]{1,40}")
INVALID = "[invalide]"
TEXT_FIELDS = {"type_evenement", "action", "outil", "agent_id", "session_id", "trace_id", "etiquette_scenario",
               "horodatage_evenement", "timestamp"}
NESTED_FIELDS = {"ressource": ("type", "id"), "acteur": ("role",), "approbation": ("requise", "approuvee")}
# Seuls ces champs de l'agent sont journalisés : il ne peut pas imiter un champ du serveur (finding_id, rule...)
KNOWN_FIELDS = TEXT_FIELDS | set(NESTED_FIELDS) | {"event_id", "parent_event_id", "quantite", "octets_transferes"}


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class StandardEvent:
    event_id: str
    parent_event_id: str
    timestamp: str
    received_at: float
    agent_id: str
    agent_role: str
    session_id: str
    trace_id: str
    span_id: str
    event_type: str
    action: str
    resource_type: str
    resource_id: str
    tool_name: str
    quantity: int
    bytes_transferred: int
    approval_required: object
    approval_granted: object
    scenario: str
    source_ip: str
    identity_verified: bool
    identity_flags: list = field(default_factory=list)
    outcome: str = "pending"
    invalid_fields: list = field(default_factory=list)

    @property
    def actor_key(self):
        """Clé de corrélation des activités : l'agent vérifié, sinon la source réseau."""
        return self.agent_id if self.identity_verified else f"unverified:{self.source_ip}"

    @property
    def resource_key(self):
        return f"{self.resource_type}/{self.resource_id}"

    def to_dict(self):
        return asdict(self)


def _clean_text(value, pattern=ID_PATTERN):
    """Renvoie (valeur, valide). Absent ou vide est accepté : l'absence est jugée par les règles de détection."""
    if value is None or value == "" or (isinstance(value, str) and pattern.fullmatch(value)):
        return value, True
    return INVALID, False


def clean_event(raw):
    """Valide les textes fournis par l'agent avant tout usage (détection, journaux, traces, Wazuh).

    Renvoie ``(événement nettoyé, champs invalides, nombre de champs inconnus retirés)``. Une valeur interdite est
    remplacée par ``[invalide]`` ; l'événement reste traité pour que la tentative laisse une trace.
    """
    clean, invalid = {}, []
    for key, value in raw.items():
        if key not in KNOWN_FIELDS:
            continue
        if key in NESTED_FIELDS:
            if value is not None and not isinstance(value, dict):
                clean[key] = {}
                invalid.append(key)
                continue
            clean[key] = {}
            for name in NESTED_FIELDS[key]:
                if name not in (value or {}):
                    continue
                item = value[name]
                if key == "approbation":
                    valid = item is None or isinstance(item, bool)
                    item = item if valid else False  # jamais interprété comme une approbation
                else:
                    item, valid = _clean_text(item)
                clean[key][name] = item
                if not valid:
                    invalid.append(f"{key}.{name}")
        elif key in TEXT_FIELDS:
            pattern = TIME_PATTERN if key in ("horodatage_evenement", "timestamp") else ID_PATTERN
            clean[key], valid = _clean_text(value, pattern)
            if not valid:
                invalid.append(key)
        else:
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError("quantite_ou_octets_non_entier")
            clean[key] = value  # identifiants et quantités : contrôlés par normalize_event
    return clean, invalid, len(set(raw) - KNOWN_FIELDS)


def _checked_id(value, name, required=False):
    if value is None or value == "":
        if required:
            raise ValueError(f"{name}_obligatoire")
        return ""
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise ValueError(f"{name}_invalide")
    return value


def _text(value, limit=128):
    return value[:limit] if isinstance(value, str) else ""


def normalize_event(raw, identity, trace_id, span_id, received_at=None, source_ip="", flags_extra=(),
                    invalid_fields=()):
    """Transforme l'événement brut envoyé par l'agent (format V0 + champs d'identité) en StandardEvent.

    Lève ValueError pour un événement structurellement invalide (HTTP 400, comme en V0).
    """
    if not isinstance(raw, dict):
        raise ValueError("evenement_doit_etre_un_objet")
    ressource = raw.get("ressource") if isinstance(raw.get("ressource"), dict) else {}
    approbation = raw.get("approbation") if isinstance(raw.get("approbation"), dict) else {}
    try:
        quantity = int(raw.get("quantite", 0))
        transferred = int(raw.get("octets_transferes", 0))
    except (TypeError, ValueError):
        raise ValueError("quantite_ou_octets_non_entier")
    flags = list(identity.flags) + list(flags_extra)
    if invalid_fields:
        flags.append("invalid_field")
    if quantity < 0 or transferred < 0:
        flags.append("negative_quantity")
    event_type = _text(raw.get("type_evenement"))
    resource_type = _text(ressource.get("type"))
    resource_id = _text(ressource.get("id"))
    tool_name = _text(raw.get("outil")) or (resource_id if resource_type == "outil" else "")
    return StandardEvent(
        event_id=_checked_id(raw.get("event_id"), "event_id") or str(uuid.uuid4()),
        parent_event_id=_checked_id(raw.get("parent_event_id"), "parent_event_id"),
        timestamp=_text(raw.get("horodatage_evenement") or raw.get("timestamp"), 40) or now_iso(),
        received_at=received_at if received_at is not None else time.time(),
        agent_id=identity.agent_id,
        agent_role=identity.agent_role,
        session_id=identity.session_id,
        trace_id=trace_id,
        span_id=span_id,
        event_type=event_type,
        action=_text(raw.get("action")),
        resource_type=resource_type,
        resource_id=resource_id,
        tool_name=tool_name,
        quantity=quantity,
        bytes_transferred=transferred,
        approval_required=approbation.get("requise"),
        approval_granted=approbation.get("approuvee"),
        scenario=_text(raw.get("etiquette_scenario"), 64),
        source_ip=source_ip,
        identity_verified=identity.verified,
        identity_flags=flags,
        invalid_fields=list(invalid_fields),
    )
