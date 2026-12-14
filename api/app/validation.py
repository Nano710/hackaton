"""Contrat, fenêtre glissante et contrôles avant toute écriture."""
import base64
import hashlib
import json
import re
import time
from collections import deque
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from . import hklib

FIELDS = set("batch_id created_at source_module public_key payload_hash signature pow_challenge pow_nonce pow_difficulty logs".split())
EVENT = set("log_id timestamp source_type source_node src_ip dst_ip subject_id actor action status free_text event_type".split())
UUID = re.compile(r"[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}")
HEX = re.compile("[0-9a-f]{64}")
B64 = re.compile("[A-Za-z0-9+/]+={0,2}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
# Memes options que hklib.canonical_json ; json.dumps recree un encodeur a chaque appel (500 par lot).
CANONICAL = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode
CODES = dict(structure=422, pow=429, hash=422, key=403, signature=403, clock=422, replay=409)


class Window:
    def __init__(self):
        self.entries = deque()
        self.count = 0

    def tick(self, n=0, now=None):
        now = time.monotonic() if now is None else now
        while self.entries and self.entries[0][0] <= now - 1:
            self.count -= self.entries.popleft()[1]
        if n:
            self.entries.append((now, n))
            self.count += n
        return 8 if self.count > 20000 else 6


def date(s):
    if not DATE.fullmatch(s):
        raise ValueError
    return datetime.fromisoformat(s if not s.endswith('z') else s[:-1]+'Z')


def structure(b):
    try:
        if type(b) is not dict or b.keys() != FIELDS:
            return False
        if not (type(b['logs']) is list and 1 <= len(b['logs']) <= 500
                and UUID.fullmatch(b['batch_id']) and date(b['created_at'])
                and type(b['source_module']) is str and 1 <= len(b['source_module']) <= 64
                and '\0' not in b['source_module']
                and 80 <= len(b['public_key']) <= 1024 and B64.fullmatch(b['public_key'])
                and HEX.fullmatch(b['payload_hash'])
                and 80 <= len(b['signature']) <= 256 and B64.fullmatch(b['signature'])
                and type(b['pow_challenge']) is str and 8 <= len(b['pow_challenge']) <= 128
                and type(b['pow_nonce']) is int and b['pow_nonce'] >= 0
                and type(b['pow_difficulty']) is int and b['pow_difficulty'] in (6, 8)):
            return False
        b['source_module'].encode()
        b['pow_challenge'].encode()
        for e in b['logs']:
            if not (type(e) is dict and e.keys() == EVENT
                    and UUID.fullmatch(e['log_id']) and date(e['timestamp'])
                    and e['source_type'] in ('http', 'ssh', 'db')
                    and e['event_type'] in ('normal', 'ddos', 'brute_force', 'sqli', 'secret_leak')
                    and type(e['status']) is int and 0 <= e['status'] <= 599):
                return False
            for k, lo, hi in (('source_node',1,64), ('src_ip',2,45), ('dst_ip',2,45),
                              ('subject_id',1,128), ('actor',1,128), ('action',1,512), ('free_text',0,4096)):
                if not (type(e[k]) is str and lo <= len(e[k]) <= hi):
                    return False
        return True
    except (ValueError, TypeError, OverflowError):
        return False


def check(b, bits, fingerprint, key, now=None):
    """Un encodage par événement sert au hash signé et aux feuilles Merkle."""
    if not structure(b):
        return 'structure', None
    if not hklib.pow_ok(b['pow_challenge'], b['payload_hash'], b['pow_nonce'], bits):
        return 'pow', None
    try:
        parts = [CANONICAL(e).encode('utf-8') for e in b['logs']]
    except UnicodeError:
        return 'structure', None
    digest = hashlib.sha256(b'[' + b','.join(parts) + b']').digest()
    if digest.hex() != b['payload_hash']:
        return 'hash', None
    try:
        if hklib.key_fingerprint(b['public_key']) != fingerprint:
            return 'key', None
    except ValueError:
        return 'key', None
    try:
        key.verify(base64.b64decode(b['signature'], validate=True), digest,
                   ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (ValueError, InvalidSignature):
        return 'signature', None
    if abs(((now or datetime.now(timezone.utc)) - date(b['created_at'])).total_seconds()) >= 120:
        return 'clock', None
    return None, [hashlib.sha256(part).digest() for part in parts]


def unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError
    return data


def parse(raw):
    try:
        b = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
        # Les demi-surrogates JSON isoles doivent echouer avant la PoW.
        if any(mark in raw for mark in (b'\\ud', b'\\uD')):
            json.dumps(b, ensure_ascii=False).encode()
        return b if type(b) is dict else {}
    except (ValueError, RecursionError):
        return {}
