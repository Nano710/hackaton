"""Partie 2 : les 7 contrôles d'un lot reçu sur POST /ingest/batch.

Ce module ne touche ni la base ni MinIO : il dit seulement « accepté » ou « refusé, pour
telle cause, avec tel code ». La route (main.py) s'occupe des métriques, de la ligne
`rejections` et de l'appel à la partie 3. On peut donc le tester sans Docker.

Ordre imposé par SUJET.md, arrêt au premier échec :
  1 structure  -> 422     4 clé        -> 403     7 rejeu -> 409
  2 PoW        -> 429     5 signature  -> 403
  3 hash       -> 422     6 fraîcheur  -> 422
Les contrôles bon marché passent d'abord : la PoW coûte un seul SHA-256 et arrête une
inondation de faux lots avant tout calcul coûteux (canonicalisation de 500 événements, ECDSA).
"""

from __future__ import annotations

import hmac
import json
import re
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from . import hklib

MAX_EVENTS = 500
# 500 événements au maximum (~5 Kio chacun d'après event.schema.json, échappements JSON compris) :
# au-delà, ce n'est pas un lot légitime ; on coupe la lecture pour ne pas saturer la mémoire.
MAX_BODY_BYTES = 8 * 1024 * 1024
CLOCK_TOLERANCE_SECONDS = 120
POW_WINDOW_SECONDS = 1.0
POW_THRESHOLD_EVENTS = 20_000
POW_BITS_NORMAL = 6
POW_BITS_UNDER_ATTACK = 8
# Les lots acceptés restent en mémoire plus longtemps que la fenêtre de fraîcheur (2 x 120 s) :
# un rejeu plus vieux est de toute façon refusé par le contrôle 6.
REPLAY_MEMORY_SECONDS = 600

_UUID = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
_DATE_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
_B64 = r"^[A-Za-z0-9+/]+={0,2}$"


def parse_date_time(value: str) -> datetime:
    """Date-heure RFC 3339 avec fuseau obligatoire (format `date-time` des schémas)."""
    if not _DATE_TIME_RE.fullmatch(value):
        raise ValueError("date-heure ISO-8601 avec fuseau attendue")
    return datetime.fromisoformat(value.replace("z", "Z").replace("t", "T"))


def _check_date_time(value: str) -> str:
    parse_date_time(value)  # lève ValueError si la date est invalide (ex. mois 13)
    return value


# --- 1. structure : traduction fidèle de batch.schema.json et event.schema.json ---------
# strict=True : pas de conversion silencieuse (un booléen ou un nombre à virgule n'est pas un
# entier, un nombre n'est pas une chaîne). Les modèles servent seulement à VALIDER : on garde le
# dictionnaire reçu tel quel pour les calculs d'empreinte, qui doivent porter sur l'original.

class _Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    log_id: str = Field(pattern=_UUID)
    timestamp: str
    source_type: str = Field(pattern=r"^(http|ssh|db)$")
    source_node: str = Field(min_length=1, max_length=64)
    src_ip: str = Field(min_length=2, max_length=45)
    dst_ip: str = Field(min_length=2, max_length=45)
    subject_id: str = Field(min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=512)
    status: int = Field(ge=0, le=599)
    free_text: str = Field(max_length=4096)
    event_type: str = Field(pattern=r"^(normal|ddos|brute_force|sqli|secret_leak)$")

    @field_validator("timestamp")
    @classmethod
    def _timestamp_format(cls, value: str) -> str:
        return _check_date_time(value)


class _Envelope(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    batch_id: str = Field(pattern=_UUID)
    created_at: str
    source_module: str = Field(min_length=1, max_length=64)
    public_key: str = Field(min_length=80, max_length=1024, pattern=_B64)
    payload_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(min_length=80, max_length=256, pattern=_B64)
    pow_challenge: str = Field(min_length=8, max_length=128)
    # Borne haute : le nonce est rangé en bigint dans custody (partie 3).
    pow_nonce: int = Field(ge=0, le=2**63 - 1)
    pow_difficulty: int  # annoncé par le client, vérifié mais JAMAIS utilisé comme exigence
    logs: list[_Event] = Field(min_length=1, max_length=MAX_EVENTS)

    @field_validator("created_at")
    @classmethod
    def _created_at_format(cls, value: str) -> str:
        return _check_date_time(value)

    @field_validator("pow_difficulty")
    @classmethod
    def _difficulty_enum(cls, value: int) -> int:
        if value not in (6, 8):
            raise ValueError("pow_difficulty doit valoir 6 ou 8")
        return value


def _reject_constant(name: str) -> Any:
    raise ValueError(f"valeur JSON non standard : {name}")


# --- 2. fenêtre glissante de la preuve de travail -------------------------------------

class PowWindow:
    """Événements reçus pendant la dernière seconde (lot courant compris).

    Une seule instance par processus ; asyncio n'exécute qu'une coroutine à la fois et aucune
    méthode n'attend (`await`), donc pas besoin de verrou.
    """

    def __init__(self, seconds: float = POW_WINDOW_SECONDS, threshold: int = POW_THRESHOLD_EVENTS) -> None:
        self.seconds = seconds
        self.threshold = threshold
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0

    def _prune(self, now: float) -> None:
        limit = now - self.seconds
        while self._entries and self._entries[0][0] <= limit:
            self._total -= self._entries.popleft()[1]

    def add(self, now: float, events: int) -> None:
        self._prune(now)
        self._entries.append((now, events))
        self._total += events

    def events(self, now: float) -> int:
        self._prune(now)
        return self._total

    def required_bits(self, now: float) -> int:
        """Difficulté exigée par le SERVEUR : 6 bits jusqu'à 20 000 événements/s, 8 au-delà."""
        return POW_BITS_NORMAL if self.events(now) <= self.threshold else POW_BITS_UNDER_ATTACK


# --- 7. rejeu --------------------------------------------------------------------------

class ReplayGuard:
    """batch_id acceptés (ou en cours d'acceptation) récemment, dans ce processus.

    Complète la vérification durable (table custody, contrainte UNIQUE sur batch_id) :
      - bloque deux copies du même lot arrivées en même temps, avant toute écriture ;
      - reste efficace tant que la partie 3 n'écrit pas encore custody.
    """

    def __init__(self, memory_seconds: float = REPLAY_MEMORY_SECONDS) -> None:
        self.memory_seconds = memory_seconds
        self._seen: dict[str, float] = {}

    def __contains__(self, batch_id: str) -> bool:
        return batch_id in self._seen

    def reserve(self, batch_id: str, now: float) -> bool:
        """Réserve le batch_id ; faux s'il est déjà pris. Sans `await` : atomique sous asyncio."""
        if batch_id in self._seen:
            return False
        self._seen[batch_id] = now
        return True

    def release(self, batch_id: str) -> None:
        """Annule une réservation (le stockage a échoué : le lot n'a pas été accepté)."""
        self._seen.pop(batch_id, None)

    def prune(self, now: float) -> None:
        limit = now - self.memory_seconds
        for batch_id in [b for b, at in self._seen.items() if at < limit]:
            del self._seen[batch_id]

    def __len__(self) -> int:
        return len(self._seen)


# --- résultat -----------------------------------------------------------------------

@dataclass
class Verdict:
    accepted: bool
    http_code: int
    cause: str | None = None          # structure | pow | hash | key | signature | clock | replay
    detail: str = ""
    batch_id: str | None = None       # tel que reçu (texte), pour la ligne rejections
    source_module: str = ""           # pour le pseudonyme de l'expéditeur
    event_count: int = 0              # événements annoncés dans le lot (0 si illisible)
    required_bits: int | None = None  # difficulté exigée (None si on n'est pas allé jusqu'à la PoW)
    pow_valid: bool | None = None     # None si la PoW n'a pas été contrôlée
    envelope: dict[str, Any] = field(default_factory=dict)  # lot reçu, intact (si accepté)


def _reject(code: int, cause: str, detail: str, **context: Any) -> Verdict:
    return Verdict(accepted=False, http_code=code, cause=cause, detail=detail, **context)


class Checker:
    """Applique les 7 contrôles. Un objet par processus (garde la fenêtre PoW et le rejeu)."""

    def __init__(self, trusted_fingerprint: str, window: PowWindow | None = None,
                 replay_guard: ReplayGuard | None = None) -> None:
        self.trusted_fingerprint = trusted_fingerprint.strip().lower()
        self.window = window or PowWindow()
        self.replay_guard = replay_guard or ReplayGuard()
        self._key_cache: dict[str, Any] = {}

    def _public_key(self, public_key_b64: str):
        # Seule la clé dont l'empreinte est de confiance arrive ici : le cache reste minuscule.
        key = self._key_cache.get(public_key_b64)
        if key is None:
            key = hklib.load_public_key(public_key_b64)
            self._key_cache = {public_key_b64: key}
        return key

    async def check(self, body: bytes | None, *, now: datetime, monotonic: float | None = None,
                    already_accepted: Callable[[str], Awaitable[bool]] | None = None) -> Verdict:
        """`body` : octets reçus, ou None si la lecture a été coupée (lot trop volumineux).
        `now` : horloge du serveur (UTC). `already_accepted` : recherche durable (custody)."""
        mono = time.monotonic() if monotonic is None else monotonic

        # 1. structure ---------------------------------------------------------------
        if body is None or len(body) > MAX_BODY_BYTES:
            return _reject(422, "structure", "lot trop volumineux")
        try:
            raw = json.loads(body, parse_constant=_reject_constant)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _reject(422, "structure", "JSON illisible")
        if not isinstance(raw, dict):
            return _reject(422, "structure", "objet JSON attendu")
        context = {
            "batch_id": raw["batch_id"][:64] if isinstance(raw.get("batch_id"), str) else None,
            "source_module": raw["source_module"][:64] if isinstance(raw.get("source_module"), str) else "",
            "event_count": len(raw["logs"]) if isinstance(raw.get("logs"), list) else 0,
        }
        if not 1 <= context["event_count"] <= MAX_EVENTS:  # avant pydantic : coupe court aux lots géants
            return _reject(422, "structure", f"logs : 1 à {MAX_EVENTS} événements attendus", **context)
        try:
            _Envelope.model_validate(raw)
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(part) for part in first["loc"])
            return _reject(422, "structure", f"champ invalide : {where}", **context)
        logs = raw["logs"]

        # 2. preuve de travail, sur le payload_hash ANNONCÉ, difficulté fixée par le serveur ---
        self.window.add(mono, len(logs))
        bits = self.window.required_bits(mono)
        context["required_bits"] = bits
        if not hklib.pow_ok(raw["pow_challenge"], raw["payload_hash"], raw["pow_nonce"], bits):
            return _reject(429, "pow", f"preuve de travail insuffisante ({bits} bits exigés)",
                           pow_valid=False, **context)
        context["pow_valid"] = True

        # 3. hash du tableau logs canonique ------------------------------------------
        try:
            computed = hklib.payload_hash(logs)
        except (ValueError, TypeError):
            return _reject(422, "hash", "logs non canonisables", **context)
        if not hmac.compare_digest(computed, raw["payload_hash"]):
            return _reject(422, "hash", "payload_hash ne correspond pas aux logs", **context)

        # 4. empreinte de la clé : la clé de l'enveloppe n'est pas une autorité ------------
        try:
            fingerprint = hklib.key_fingerprint(raw["public_key"])
        except ValueError:
            return _reject(403, "key", "clé publique illisible", **context)
        if not self.trusted_fingerprint or not hmac.compare_digest(fingerprint, self.trusted_fingerprint):
            return _reject(403, "key", "clé publique non reconnue", **context)

        # 5. signature ECDSA P-256 sur les logs canoniques -----------------------------
        try:
            public_key = self._public_key(raw["public_key"])
        except ValueError:
            return _reject(403, "signature", "clé publique inutilisable", **context)
        if not hklib.verify_signature(public_key, logs, raw["signature"]):
            return _reject(403, "signature", "signature invalide", **context)

        # 6. fraîcheur : 120 s au plus, dans le passé comme dans le futur ----------------
        created = parse_date_time(raw["created_at"])
        if abs((now - created).total_seconds()) > CLOCK_TOLERANCE_SECONDS:
            return _reject(422, "clock", "created_at hors de la fenêtre de 120 s", **context)

        # 7. rejeu -----------------------------------------------------------------------
        batch_id = raw["batch_id"].lower()
        if batch_id in self.replay_guard:
            return _reject(409, "replay", "lot déjà reçu", **context)
        if already_accepted is not None and await already_accepted(batch_id):
            return _reject(409, "replay", "lot déjà reçu", **context)
        # Revérifié après l'attente ci-dessus : une copie a pu être réservée entre-temps.
        if not self.replay_guard.reserve(batch_id, mono):
            return _reject(409, "replay", "lot déjà reçu", **context)

        context["batch_id"] = batch_id  # forme normalisée, celle qui est réservée
        return Verdict(accepted=True, http_code=202, envelope=raw, **context)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
