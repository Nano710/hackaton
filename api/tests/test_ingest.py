"""Partie 2 : un test par contrôle de POST /ingest/batch, plus les 8 lots de KIT/sample-corpus.

Depuis le dossier d'équipe :  python -m pytest api/tests -q
Sans Docker : on teste app/ingest.py, qui ne touche ni la base ni MinIO.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib, ingest  # noqa: E402

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
# Empreinte de la clé DEV publique du kit (les lots de sample-corpus sont signés avec elle).
DEV_FINGERPRINT = os.environ.get(
    "HK_DEV_FINGERPRINT", "d1c90cffe462bc92086e78e181b40a7f3b83435ce1d95ac2df8ce6ba4149adba")


# --- fabrication de lots ------------------------------------------------------------

class Signer:
    def __init__(self) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        der = self.private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.public_b64 = base64.b64encode(der).decode()
        self.fingerprint = hklib.key_fingerprint(self.public_b64)

    def sign(self, logs: list[dict]) -> str:
        return base64.b64encode(self.private.sign(hklib.canonical_json(logs), ec.ECDSA(hashes.SHA256()))).decode()


TRUSTED = Signer()
OTHER = Signer()


def event(i: int = 0) -> dict:
    return {
        "log_id": str(uuid.uuid4()), "timestamp": "2026-06-01T11:59:59.000Z", "source_type": "http",
        "source_node": "generator-a", "src_ip": f"203.0.113.{i % 250 + 1}", "dst_ip": "10.0.0.8",
        "subject_id": str(uuid.uuid4()), "actor": "web", "action": "GET /", "status": 200,
        "free_text": "ok", "event_type": "normal",
    }


def mine(challenge: str, announced_hash: str, min_bits: int, max_bits: int = 256) -> int:
    """Nonce dont le digest a entre min_bits et max_bits-1 bits de tête à zéro."""
    nonce = 0
    while True:
        bits = hklib.leading_zero_bits(hklib.pow_digest(challenge, announced_hash, nonce))
        if min_bits <= bits < max_bits:
            return nonce
        nonce += 1


def batch(n: int = 3, *, signer: Signer = TRUSTED, created_at: datetime = NOW, pow_bits: tuple[int, int] = (6, 256),
          logs: list[dict] | None = None) -> dict:
    logs = logs if logs is not None else [event(i) for i in range(n)]
    payload_hash = hklib.payload_hash(logs)
    challenge = uuid.uuid4().hex
    return {
        "batch_id": str(uuid.uuid4()), "created_at": created_at.isoformat().replace("+00:00", "Z"),
        "source_module": "tests", "public_key": signer.public_b64, "payload_hash": payload_hash,
        "signature": signer.sign(logs), "pow_challenge": challenge,
        "pow_nonce": mine(challenge, payload_hash, *pow_bits), "pow_difficulty": 6, "logs": logs,
    }


def send(checker: ingest.Checker, envelope: dict | bytes, *, now: datetime = NOW, mono: float = 1000.0,
         durable: set[str] | None = None) -> ingest.Verdict:
    body = envelope if isinstance(envelope, bytes) else json.dumps(envelope).encode()

    async def lookup(batch_id: str) -> bool:
        return batch_id in (durable or set())

    return asyncio.run(checker.check(body, now=now, monotonic=mono, already_accepted=lookup))


@pytest.fixture
def checker() -> ingest.Checker:
    return ingest.Checker(TRUSTED.fingerprint)


def assert_rejected(verdict: ingest.Verdict, code: int, cause: str) -> None:
    assert (verdict.accepted, verdict.http_code, verdict.cause) == (False, code, cause), verdict.detail


# --- un lot valide -------------------------------------------------------------------

def test_valid_batch_is_accepted(checker):
    verdict = send(checker, batch())
    assert verdict.accepted and verdict.http_code == 202
    assert verdict.required_bits == 6


# --- 1. structure -> 422 -------------------------------------------------------------

@pytest.mark.parametrize("mutate", [
    lambda b: b.pop("signature"),                          # champ requis absent
    lambda b: b.update(logs=[]),                           # 0 événement
    lambda b: b.update(extra="x"),                         # champ inconnu
    lambda b: b.update(batch_id="pas-un-uuid"),
    lambda b: b.update(created_at="2026-06-01 12:00:00"),  # pas de fuseau
    lambda b: b.update(pow_difficulty=7),
    lambda b: b.update(pow_nonce=-1),
    lambda b: b["logs"][0].update(status=True),            # un booléen n'est pas un entier
    lambda b: b["logs"][0].update(source_type="ftp"),
    lambda b: b["logs"][0].pop("free_text"),
], ids=["champ-absent", "zero-log", "champ-inconnu", "uuid", "date-sans-fuseau", "difficulte-7",
        "nonce-negatif", "status-booleen", "source-type", "log-incomplet"])
def test_structure_422(checker, mutate):
    envelope = batch()
    mutate(envelope)
    assert_rejected(send(checker, envelope), 422, "structure")


def test_structure_501_logs_422(checker):
    envelope = batch(1)
    envelope["logs"] = envelope["logs"] * 501
    assert_rejected(send(checker, envelope), 422, "structure")


@pytest.mark.parametrize("body", [b"{pas du json", b"[]", b'{"pow_nonce": NaN}', None])
def test_structure_unreadable_422(checker, body):
    assert_rejected(asyncio.run(checker.check(body, now=NOW)), 422, "structure")


def test_500_logs_accepted(checker):
    assert send(checker, batch(500)).accepted


# --- 2. preuve de travail -> 429 -----------------------------------------------------

def test_pow_insufficient_429(checker):
    assert_rejected(send(checker, batch(pow_bits=(0, 6))), 429, "pow")


def test_pow_client_difficulty_is_ignored(checker):
    """Le client annonce 8 bits mais n'en fournit que 6 : en temps calme, le serveur en exige 6."""
    envelope = batch(pow_bits=(6, 7))
    envelope["pow_difficulty"] = 8
    assert send(checker, envelope).accepted


def test_pow_8_bits_above_20000_events_per_second(checker):
    checker.window.add(1000.0, 20_000)                     # fenêtre déjà pleine
    verdict = send(checker, batch(pow_bits=(6, 8)), mono=1000.5)
    assert_rejected(verdict, 429, "pow")
    assert verdict.required_bits == 8
    assert send(checker, batch(pow_bits=(8, 256)), mono=1000.6).accepted


def test_pow_window_returns_to_6_bits():
    window = ingest.PowWindow()
    window.add(10.0, 20_001)
    assert window.required_bits(10.5) == 8
    assert window.required_bits(11.01) == 6 and window.events(11.01) == 0


def test_pow_window_counts_current_batch():
    window = ingest.PowWindow()
    window.add(10.0, 20_000)
    assert window.required_bits(10.0) == 6                 # 20 000 : encore 6 bits
    window.add(10.1, 1)
    assert window.required_bits(10.1) == 8                 # 20 001 : 8 bits


# --- 3. hash -> 422 ------------------------------------------------------------------

def test_hash_mismatch_422(checker):
    envelope = batch()
    envelope["logs"][0]["action"] = "modifié en route"     # payload_hash annoncé + PoW restent valides
    assert_rejected(send(checker, envelope), 422, "hash")


# --- 4. clé -> 403 -------------------------------------------------------------------

def test_other_key_correctly_signed_403(checker):
    assert_rejected(send(checker, batch(signer=OTHER)), 403, "key")


def test_unconfigured_fingerprint_refuses_everything():
    assert_rejected(send(ingest.Checker(""), batch()), 403, "key")


# --- 5. signature -> 403 -------------------------------------------------------------

def test_invalid_signature_403(checker):
    envelope = batch()
    envelope["signature"] = TRUSTED.sign([event(99)])        # bonne clé, mauvais contenu signé
    assert_rejected(send(checker, envelope), 403, "signature")


# --- 6. fraîcheur -> 422 -------------------------------------------------------------

@pytest.mark.parametrize("offset", [-300, 300, -121, 121])
def test_clock_skew_422(checker, offset):
    assert_rejected(send(checker, batch(created_at=NOW + timedelta(seconds=offset))), 422, "clock")


@pytest.mark.parametrize("offset", [-119, 119])
def test_clock_within_tolerance_accepted(checker, offset):
    assert send(checker, batch(created_at=NOW + timedelta(seconds=offset))).accepted


# --- 7. rejeu -> 409 -----------------------------------------------------------------

def test_replay_409(checker):
    envelope = batch()
    assert send(checker, envelope).accepted
    assert_rejected(send(checker, envelope), 409, "replay")


def test_replay_detected_in_durable_store(checker):
    envelope = batch()
    assert_rejected(send(checker, envelope, durable={envelope["batch_id"]}), 409, "replay")


def test_replay_released_after_storage_failure(checker):
    envelope = batch()
    first = send(checker, envelope)
    checker.replay_guard.release(first.batch_id)            # ce que fait la route si la partie 3 échoue
    assert send(checker, envelope).accepted


# --- ordre : le premier contrôle raté donne le code -------------------------------------

def test_first_failing_check_wins(checker):
    envelope = batch(signer=OTHER, pow_bits=(0, 6), created_at=NOW - timedelta(minutes=10))
    assert_rejected(send(checker, envelope), 429, "pow")    # PoW (2) avant clé (4) et horloge (6)
    envelope = batch(signer=OTHER, created_at=NOW - timedelta(minutes=10))
    assert_rejected(send(checker, envelope), 403, "key")    # clé (4) avant horloge (6)


def test_rejected_batch_is_not_reserved(checker):
    """Un lot refusé (ici trop vieux) ne bloque pas un renvoi corrigé du même batch_id."""
    envelope = batch(created_at=NOW - timedelta(minutes=10))
    assert_rejected(send(checker, envelope), 422, "clock")
    assert len(checker.replay_guard) == 0


# --- les 8 lots de KIT/sample-corpus, comparés à manifest.json --------------------------

def _corpus() -> Path:
    env = os.environ.get("HK_KIT_CORPUS")
    if env:
        return Path(env)
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT/sample-corpus"):
            return candidate
    pytest.skip("KIT/sample-corpus introuvable : définir HK_KIT_CORPUS")


def test_sample_corpus_matches_manifest():
    corpus = _corpus()
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    checker = ingest.Checker(DEV_FINGERPRINT)
    # Précondition du manifeste : « fixture time accepted ». L'horloge du serveur est donc
    # placée à la date des lots (2026-01-15T10:00:00Z) ; le lot 08 reste 10 ans dans le futur.
    fixture_now = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    results = []
    for case in manifest["cases"]:                          # dans l'ordre : 05 puis sa copie 06
        body = (corpus / case["file"]).read_bytes()
        verdict = asyncio.run(checker.check(body, now=fixture_now))
        expected = case.get("expected_http", 202)
        results.append((case["file"], expected, verdict.http_code))
    assert all(expected == got for _, expected, got in results), results


def test_sample_corpus_08_is_future_skew():
    envelope = json.loads((_corpus() / "08-clock-skew-future.json").read_text(encoding="utf-8"))
    assert ingest.parse_date_time(envelope["created_at"]).year == 2036
