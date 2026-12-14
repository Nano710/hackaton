"""Partie 3 : nettoyage, pseudonymes, chiffrement par sujet, archive, tout-ou-rien.

Depuis le dossier d'équipe :  python -m pytest api/tests -q
Sans Docker : la base et MinIO sont remplacés par des doublures en mémoire (FakeDatabase,
FakeObjects) capables de tomber en panne à l'étape choisie.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib, storage  # noqa: E402

HMAC_KEY = "cle-hmac-de-test"
MASTER = "cle-maitre-de-test"

# Détecteur du jury (monitoring/exporters/postgres-queries.yaml, hk_db_secret_scan) : doit rester muet.
JURY_SECRET_SCAN = re.compile(
    r"(bearer\s+[a-z0-9._~+/-]{12,}|(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*[^\s\[]"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})", re.IGNORECASE)

# Les 5 secrets du générateur du kit, puis des variantes « sous des formes variées ».
GENERATOR_SECRETS = [
    ("debug: Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9", "token", "HKDEV-token-1000"),
    ("login failed for admin password=HKDEV-pass-1001!", "password", "HKDEV-pass-1001"),
    ("upstream error, Cookie: session_id=HKDEV-cookie-1002; Path=/; HttpOnly", "cookie", "HKDEV-cookie-1002"),
    ("config dump api_key=HKDEV-apikey-1003-sk_test_51Hx", "key", "HKDEV-apikey-1003"),
    ("stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-1004 -----END PRIVATE KEY-----", "key", "HKDEV-privkey-1004"),
]
VARIANTS = [
    ('{"password": "Tr0ub4dor&3"}', "password", "Tr0ub4dor"),
    ("user=bob pwd: hunter22", "password", "hunter22"),
    ("mot de passe = Soleil2026", "password", "Soleil2026"),
    ("GET /login?user=x&token=abcDEF123456&lang=fr", "token", "abcDEF123456"),
    ("Set-Cookie: JSESSIONID=8F2A9C1B77; Secure", "cookie", "8F2A9C1B77"),
    ("sessionid=zz9plural", "cookie", "zz9plural"),
    ("aws key AKIAABCDEFGHIJKLMNOP leaked", "key", "AKIAABCDEFGHIJKLMNOP"),
    ("stripe sk_live_4eC39HqLyjWDarjtT1zdp7dc", "key", "sk_live_4eC39HqLyjWDarjtT1zdp7dc"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "token", "dozjgNryP4J3"),
    ("Authorization: Basic YWRtaW46c2VjcmV0", "password", "YWRtaW46c2VjcmV0"),
    ("db url postgres://admin:S3cr3t!@db:5432/app", "password", "S3cr3t"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "key", "MIIEow"),
    ("client_secret: 'abc def'", "password", "abc def"),
]
HARMLESS = ["Opération locale terminée", "Rafale de requêtes anormale", "Échec d’authentification répété",
            "Motif SQL suspect détecté: UNION SELECT", "token expired after 3600s", ""]


# --- 1. nettoyage des secrets --------------------------------------------------------

@pytest.mark.parametrize("text,kind,secret", GENERATOR_SECRETS + VARIANTS)
def test_secret_is_redacted(text, kind, secret):
    cleaned, found = storage.redact_secrets(text)
    assert secret not in cleaned
    assert f"[REDACTED:{kind}]" in cleaned
    assert found[kind] >= 1 and set(found) <= set(storage.SECRET_KINDS)
    assert not JURY_SECRET_SCAN.search(cleaned), cleaned


@pytest.mark.parametrize("text", HARMLESS)
def test_harmless_text_unchanged(text):
    assert storage.redact_secrets(text) == (text, {})


def test_redaction_is_idempotent():
    once, _ = storage.redact_secrets("password=abc123 Bearer abcdefghijklmnop")
    twice, found = storage.redact_secrets(once)
    assert twice == once and not found


# --- 1 bis. données personnelles dans le texte ------------------------------------------

def test_personal_data_masked_in_text():
    pseudo = storage.make_pseudonymizer(HMAC_KEY)
    text = "connexion de 198.51.100.7 (alice@example.org) vers 2001:db8::1 pour 9b2f8a4e-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
    masked = storage.mask_personal(text, {}, pseudo)
    for value in ("198.51.100.7", "alice@example.org", "2001:db8::1", "9b2f8a4e-1c2d-4e5f-8a9b-0c1d2e3f4a5b"):
        assert value not in masked
    assert f"[IP:{pseudo('198.51.100.7')}]" in masked     # même pseudonyme que dans les colonnes


def test_known_values_of_the_event_replaced():
    pseudo = storage.make_pseudonymizer(HMAC_KEY)
    masked = storage.mask_personal("login failed for admin", {"admin": "[ACTOR:x]"}, pseudo)
    assert masked == "login failed for [ACTOR:x]"


def test_clock_time_is_not_taken_for_an_ipv6():
    pseudo = storage.make_pseudonymizer(HMAC_KEY)
    assert storage.mask_personal("job lancé à 12:30:45", {}, pseudo) == "job lancé à 12:30:45"


# --- 2. pseudonymes ----------------------------------------------------------------

def test_pseudonym_is_stable_and_keyed():
    pseudo = storage.make_pseudonymizer(HMAC_KEY)
    assert pseudo("203.0.113.10") == pseudo("203.0.113.10") == hklib.pseudonym(HMAC_KEY, "203.0.113.10")
    assert pseudo("203.0.113.10") != pseudo("203.0.113.11")
    assert storage.make_pseudonymizer("autre-cle")("203.0.113.10") != pseudo("203.0.113.10")
    assert len(pseudo("x")) == 16 and "203.0.113.10" not in pseudo("203.0.113.10")


# --- 2 bis. chiffrement par sujet ----------------------------------------------------------

def test_subject_key_wrap_unwrap():
    ring = storage.KeyRing(MASTER)
    dek, wrapped = ring.new_key("sujetA")
    assert ring.unwrap("sujetA", wrapped) == dek and dek not in wrapped
    with pytest.raises(InvalidTag):
        ring.unwrap("sujetB", wrapped)                     # clé recopiée sur un autre sujet
    with pytest.raises(InvalidTag):
        storage.KeyRing("autre-maitre").unwrap("sujetA", wrapped)


def test_personal_encrypt_decrypt():
    dek, _ = storage.KeyRing(MASTER).new_key("s")
    personal = {"src_ip": "203.0.113.10", "subject_id": "p-1"}
    block = storage.encrypt_personal(dek, personal, "batch", "log-1")
    assert "203.0.113.10" not in json.dumps(block)
    assert storage.decrypt_personal(dek, block, "batch", "log-1") == personal
    with pytest.raises(InvalidTag):
        storage.decrypt_personal(dek, block, "batch", "log-2")      # bloc déplacé vers un autre événement
    other, _ = storage.KeyRing(MASTER).new_key("s")
    with pytest.raises(InvalidTag):
        storage.decrypt_personal(other, block, "batch", "log-1")    # clé détruite puis recréée : illisible


# --- préparation d'un lot ------------------------------------------------------------------

def event(subject: str, text: str = "Opération locale terminée", ip: str = "203.0.113.10") -> dict:
    return {"log_id": str(uuid.uuid4()), "timestamp": "2026-06-01T11:59:59.000Z", "source_type": "http",
            "source_node": "generator-a", "src_ip": ip, "dst_ip": "10.0.0.8", "subject_id": subject,
            "actor": "admin-console", "action": "POST /login", "status": 401, "free_text": text,
            "event_type": "secret_leak"}


def envelope(logs: list[dict], batch_id: str | None = None) -> dict:
    return {"batch_id": batch_id or str(uuid.uuid4()), "created_at": "2026-06-01T12:00:00Z",
            "source_module": "tests", "public_key": "x", "payload_hash": hklib.payload_hash(logs),
            "signature": "sig", "pow_challenge": "challenge", "pow_nonce": 7, "pow_difficulty": 6, "logs": logs}


def test_clean_batch_merkle_on_received_events():
    logs = [event("alice", text) for text, _, _ in GENERATOR_SECRETS]
    clean = storage.clean_batch(envelope(logs), "b", storage.make_pseudonymizer(HMAC_KEY))
    assert clean.merkle_root == hklib.merkle_root(hklib.merkle_leaves(logs))
    assert clean.redactions == {"token": 1, "password": 1, "cookie": 1, "key": 2}
    assert clean.subject_pseudos == [hklib.pseudonym(HMAC_KEY, "alice")]


def test_archive_and_rows_have_no_personal_data_in_clear():
    logs = [event("alice-1234", text, ip="198.51.100.77") for text, _, _ in GENERATOR_SECRETS]
    env = envelope(logs)
    pseudo = storage.make_pseudonymizer(HMAC_KEY)
    clean = storage.clean_batch(env, env["batch_id"], pseudo)
    ring = storage.KeyRing(MASTER)
    dek, _ = ring.new_key(clean.subject_pseudos[0])
    archive = storage.build_archive(env, clean, {clean.subject_pseudos[0]: dek}, "fp")
    stored_text = archive.decode() + json.dumps([event.row for event in clean.events], default=str)
    for secret in ["alice-1234", "198.51.100.77", "admin-console", *(s for _, _, s in GENERATOR_SECRETS)]:
        assert secret not in stored_text, secret
    assert not JURY_SECRET_SCAN.search(stored_text)
    # ... mais on peut tout relire avec la clé du sujet (partie 5, deux approbations)
    first = json.loads(archive)["events"][0]
    assert storage.decrypt_personal(dek, first["personal"], env["batch_id"], first["log_id"])["subject_id"] == "alice-1234"


def test_erased_subject_keeps_nothing_readable():
    env = envelope([event("bob")])
    clean = storage.clean_batch(env, env["batch_id"], storage.make_pseudonymizer(HMAC_KEY))
    archive = json.loads(storage.build_archive(env, clean, {clean.subject_pseudos[0]: None}, "fp"))
    assert archive["events"][0]["personal"] == {"subject_key": clean.subject_pseudos[0], "erased": True}


def test_custody_link_matches_official_vector():
    vectors = None
    for parent in Path(__file__).resolve().parents:
        for candidate in parent.glob("*/KIT/test-vectors/custody.json"):
            vectors = json.loads(candidate.read_text(encoding="utf-8"))
    if vectors is None:
        pytest.skip("KIT/test-vectors introuvable")
    fields = vectors["fields"]
    env = {key: fields[key] for key in ("payload_hash", "created_at", "source_module", "pow_nonce", "pow_difficulty")}
    assert storage.custody_link(fields["previous_hash"], env, fields["batch_id"], fields["merkle_root"]) \
        == vectors["current_hash"]


# --- 3. tout ou rien (base et MinIO simulés) -------------------------------------------------

class Boom(RuntimeError):
    pass


class FakeDatabase:
    """Transaction simulée : rien n'est visible avant le COMMIT ; verrou de chaîne comme PostgreSQL."""

    def __init__(self, fail_at: str | None = None) -> None:
        self.fail_at = fail_at
        self.keys: dict[str, bytes | None] = {}
        self.events: list[tuple] = []
        self.custody: list[dict] = []
        self.chain_lock = asyncio.Lock()

    def _maybe_fail(self, step: str) -> None:
        if self.fail_at == step:
            raise Boom(step)

    @asynccontextmanager
    async def transaction(self):
        tx = FakeTransaction(self)
        try:
            yield tx
            self._maybe_fail("commit")
            self.keys.update(tx.keys)
            self.events += tx.events
            self.custody += tx.custody
        finally:
            if tx.locked:
                self.chain_lock.release()


class FakeTransaction:
    def __init__(self, db: FakeDatabase) -> None:
        self.db, self.keys, self.events, self.custody, self.locked = db, {}, [], [], False

    async def load_keys(self, pseudos):
        self.db._maybe_fail("load_keys")
        visible = {**self.db.keys, **self.keys}
        return {p: visible[p] for p in pseudos if p in visible}

    async def insert_keys(self, keys):
        self.db._maybe_fail("insert_keys")
        inserted = {p for p, _ in keys if p not in self.db.keys and p not in self.keys}
        self.keys.update({p: w for p, w in keys if p in inserted})
        return inserted

    async def copy_events(self, rows):
        self.db._maybe_fail("copy_events")
        self.events += rows

    async def lock_chain_head(self):
        await self.db.chain_lock.acquire()
        self.locked = True
        return self.db.custody[-1]["current_hash"] if self.db.custody else hklib.GENESIS_HASH

    async def insert_custody(self, values):
        self.db._maybe_fail("insert_custody")
        if any(row["batch_id"] == values["batch_id"] for row in self.db.custody):
            raise storage.AlreadyStored(values["batch_id"])
        self.custody.append(values)
        return len(self.db.custody) + len(self.custody)


class FakeObjects:
    def __init__(self, n1_down: bool = False) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.n1_down = n1_down

    async def put(self, node, key, data):
        if self.n1_down:
            raise ConnectionError(node)
        self.objects[(node, key)] = data
        return "v1"

    async def remove(self, node, key, version_id):
        self.objects.pop((node, key), None)


def make_store(db=None, objects=None):
    return storage.BatchStore(db or FakeDatabase(), objects or FakeObjects(), storage.KeyRing(MASTER), HMAC_KEY, "fp")


def run_store(store, env):
    return asyncio.run(store.store(env, env["batch_id"], 6))


def test_store_writes_everything():
    store = make_store()
    env = envelope([event("alice", text) for text, _, _ in GENERATOR_SECRETS])
    stored = run_store(store, env)
    db, objects = store.db, store.objects
    assert len(db.events) == 5 and len(db.custody) == 1 and len(db.keys) == 1
    link = db.custody[0]
    assert link["previous_hash"] == hklib.GENESIS_HASH and link["current_hash"] == stored.current_hash
    assert link["storage"]["object_sha256"] == hklib.sha256_hex(objects.objects[("n1", stored.object_key)])
    assert stored.object_key == f"batches/{env['batch_id']}.json"
    assert json.loads(stored.manifest)["object_sha256"] == stored.object_sha256


@pytest.mark.parametrize("step", ["load_keys", "insert_keys", "copy_events", "insert_custody", "commit"])
def test_all_or_nothing(step):
    store = make_store(FakeDatabase(fail_at=step))
    env = envelope([event("alice"), event("bob")])
    with pytest.raises(Boom):
        run_store(store, env)
    db = store.db
    assert db.keys == {} and db.events == [] and db.custody == []        # rien en base
    assert store.objects.objects == {}                                    # version N1 retirée
    assert store.keyring.cached(hklib.pseudonym(HMAC_KEY, "alice")) == (False, None)  # rien en cache


def test_n1_down_does_not_block_acceptance():
    store = make_store(objects=FakeObjects(n1_down=True))
    stored = run_store(store, envelope([event("alice")]))
    assert stored.n1_version_id is None and len(store.db.custody) == 1
    assert "n1" not in store.db.custody[0]["storage"]                    # la réplication s'en chargera


def test_replay_seen_by_database():
    store = make_store()
    env = envelope([event("alice")])
    run_store(store, env)
    with pytest.raises(storage.AlreadyStored):
        run_store(store, env)
    assert len(store.db.custody) == 1


def test_same_subject_reuses_its_key():
    store = make_store()
    run_store(store, envelope([event("alice")]))
    store.keyring.forget(hklib.pseudonym(HMAC_KEY, "alice"))             # force la relecture en base
    run_store(store, envelope([event("alice"), event("carol")]))
    assert len(store.db.keys) == 2


def test_chain_has_no_branch_under_concurrency():
    store = make_store()

    async def many():
        await asyncio.gather(*(store.store(env, env["batch_id"], 6)
                               for env in (envelope([event(f"s{i}")]) for i in range(30))))
    asyncio.run(many())
    links = store.db.custody
    assert len(links) == 30 and len({link["previous_hash"] for link in links}) == 30
    for previous, current in zip(links, links[1:]):
        assert current["previous_hash"] == previous["current_hash"]
