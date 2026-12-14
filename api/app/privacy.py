"""On ne conserve jamais le texte libre. Seules ses catégories sont utiles."""
import base64
import hashlib
import hmac
import os
import json
import re
from collections import Counter

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import hklib as h

PATTERNS = {
    'password': re.compile(r'\b(?:pass(?:word|wd|phrase)?|pwd|mot de passe|secret)\b', re.I),
    'key': re.compile(r'(?:api[ _-]?key|private[ _-]?key|access[ _-]?key|AKIA[A-Z0-9]{16}|sk[-_](?:live|test))', re.I),
    'cookie': re.compile(r'(?:cookie|session[ _-]?(?:id|key)?|jsessionid|phpsessid)', re.I),
    'token': re.compile(r'(?:bearer|token|jwt|eyJ[\w-]+\.[\w-]+\.|authorization\s*:\s*basic)', re.I),
}
# Memes options que json.dumps(..., ensure_ascii=False), sans recreer l'encodeur pour chaque evenement.
PRIVATE_JSON = json.JSONEncoder(ensure_ascii=False).encode


def pseudonymizer(secret):
    """Equivalent de hklib.pseudonym : la cle HMAC est preparee une seule fois."""
    base = hmac.new(secret.encode('utf-8'), digestmod=hashlib.sha256)
    def pseudo(value):
        mac = base.copy()
        mac.update(value.encode('utf-8'))
        return mac.hexdigest()[:16]
    return pseudo


ACTIONS = {'read_profile','update_record','list_items','GET /api/search','login_failed','SELECT rejected','debug_output'}


def mask(text):
    kinds = tuple(k for k, pat in PATTERNS.items() if pat.search(text))
    return ' '.join('[MASQUE:' + k + ']' for k in kinds) or '[MASKED]', kinds


def seal(cipher, data, aad, nonce=None):
    nonce = nonce or os.urandom(12)
    return nonce + cipher.encrypt(nonce, data, aad)


def unseal(cipher, data, aad):
    return cipher.decrypt(data[:12], data[12:], aad)


def master(settings):
    return AESGCM(hashlib.sha256(settings.master_key.encode()).digest())


async def load_keys(conn, kek, subjects):
    # L'ordre des verrous évite les interblocages entre lots.
    ids = sorted(set(subjects))
    sql = """SELECT subject_pseudo,wrapped_key FROM subject_keys
             WHERE subject_pseudo=ANY(%s) ORDER BY subject_pseudo FOR SHARE"""
    found = dict(await (await conn.execute(sql, (ids,))).fetchall())
    missing = [s for s in ids if s not in found]
    if missing:
        wrapped = [seal(kek, os.urandom(32), s.encode()) for s in missing]
        await conn.execute("""INSERT INTO subject_keys(subject_pseudo,wrapped_key)
            SELECT * FROM unnest(%s::text[],%s::bytea[]) ON CONFLICT DO NOTHING""", (missing,wrapped))
        found.update(await (await conn.execute(sql, (missing,))).fetchall())
    # Une ligne sans clé est définitive. Ne jamais la recréer.
    return {s: AESGCM(unseal(kek, w, s.encode())) if w else None for s,w in found.items()}


def encode(b, leaves, subjects, keys, secret):
    batch = b['batch_id']
    archive, rows, stats = [], [], Counter()
    aliases, masks = {}, {}

    pseudo = pseudonymizer(secret)
    # Un seul appel systeme pour les nonces du lot (96 bits aleatoires chacun) : 500 appels
    # liberaient puis reprenaient le GIL face aux threads de copie et bloquaient la boucle.
    nonces = os.urandom(12 * len(b['logs']))

    def alias(value):
        if value not in aliases:
            aliases[value] = pseudo(value)
        return aliases[value]

    for i, (e, leaf, subject) in enumerate(zip(b['logs'], leaves, subjects)):
        text = e['free_text']
        if text not in masks:
            masks[text] = mask(text)
        content, kinds = masks[text]
        if kinds:
            stats.update(kinds)
        action = e['action'] if e['action'] in ACTIONS else e['event_type']
        public = dict(log_id=e['log_id'], timestamp=e['timestamp'], source_type=e['source_type'],
                      event_type=e['event_type'], status=e['status'], action=action, content=content)
        cipher = keys[subject]
        if cipher:
            private = {k:e[k] for k in ('actor','subject_id','src_ip','dst_ip')}
            aad = f"{batch}:{i}:{leaf.hex()}".encode()
            public['encrypted'] = base64.b64encode(seal(cipher, PRIVATE_JSON(private).encode(), aad, nonces[12*i:12*i+12])).decode()
            public['subject_pseudo'] = subject
            pseudos = [alias(e['src_ip']),alias(e['dst_ip']),subject,alias(e['actor'])]
        else:
            pseudos = [r'\N'] * 4
        archive.append(public)
        # COPY texte. Tous les champs sont validés, formatés ou issus d'une liste fermée.
        rows.append('\t'.join([e['log_id'],batch,e['timestamp'],e['source_type'],alias(e['source_node']),
                               *pseudos,action,str(e['status']),e['event_type'],content,str(i),leaf.hex()])+'\n')
    body = json.dumps(dict(batch_id=batch, logs=archive), separators=(",", ":")).encode()
    return ''.join(rows).encode(), body, stats
