"""Essais locaux sur les seuls lots DEV crees par ce programme."""
import base64
import json
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import psycopg
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from minio.error import S3Error

sys.path.extend(['/srv', '/kit/generator-dev'])
import hk2026_generator as gen
from app import hklib as h, validation
from app.config import Settings, MINIO_HOSTS
from app.init_storage import client
from app.storage import read, write

cfg = Settings()
db = psycopg.connect(cfg.db_dsn, autocommit=True)
nodes = {k: client(v) for k, v in MINIO_HOSTS.items()}
dev = gen.derive_dev_private_key()
assert gen.public_key_fields(dev)[1] == cfg.generator_key_fingerprint
headers = {'X-HK-Role': 'investigator', 'X-HK-Case-ID': str(uuid.uuid4()),
           'X-HK-Reason': 'Verification locale de la preuve'}
auth = {'Authorization': 'Bearer ' + cfg.jury_token}
approvals = {'X-HK-Approval-A': cfg.approval_a, 'X-HK-Approval-B': cfg.approval_b}
ingest = '/ingest/batch'


def call(path, data=None, hdr=None, code=200):
    req = Request('http://api:8080'+path, None if data is None else h.canonical_json(data),
                  {'Content-Type': 'application/json', **(hdr or {})})
    try:
        response = urlopen(req, timeout=180 if path == "/integrity/verify" else 20)
    except HTTPError as exc:
        response = exc
    with response:
        raw = response.read()
        if code is None:
            return response.status
        assert response.status == code, (response.status, code)
        return raw.decode() if path == '/metrics' else json.loads(raw)


def lot(n=5, key=dev):
    return gen.generate_batch(seed=uuid.uuid4().int >> 80, count=n, scenario='secret_leak',
                              created_at=datetime.now(timezone.utc), difficulty=8, private_key=key)


def sql(query, *params):
    return db.execute(query, params).fetchone()


def wait(fn, seconds):
    start = time.monotonic()
    while time.monotonic()-start < seconds:
        if fn():
            return round(time.monotonic()-start, 3)
        time.sleep(.15)
    raise TimeoutError('Delai depasse')


def replicated(batch):
    return sql("SELECT storage ?& ARRAY['n1','n2','n3'] FROM custody WHERE batch_id=%s", batch)[0]


def contrats(obj, schema, root):
    """Sous-ensemble des contraintes utilisees par les trois contrats de sortie."""
    import re
    if '$ref' in schema:
        schema = root['$defs'][schema['$ref'].split('/')[-1]]
    types = {'object': dict, 'array': list, 'string': str, 'integer': int, 'boolean': bool,
             'number': (float, int), 'null': type(None)}
    kind = schema['type']
    assert any(isinstance(obj, types[k]) for k in (kind if isinstance(kind,list) else [kind]))
    if 'enum' in schema:
        assert obj in schema['enum']
    if 'minimum' in schema:
        assert type(obj) is not bool and obj >= schema['minimum']
    if isinstance(obj, str):
        assert len(obj) <= schema.get('maxLength', len(obj))
        assert re.search(schema.get('pattern',''), obj)
        if schema.get('format') == 'uuid':
            uuid.UUID(obj)
        if schema.get('format') == 'date-time':
            assert datetime.fromisoformat(obj).tzinfo
    if isinstance(obj, dict):
        assert set(schema.get('required',[])) <= obj.keys()
        for name, sub in schema.get('properties',{}).items():
            if name in obj:
                contrats(obj[name], sub, root)
    if isinstance(obj, list):
        if schema.get('uniqueItems'):
            assert len(obj) == len(set(obj))
        for item in obj:
            contrats(item, schema['items'], root)


def check():
    w = validation.Window()
    assert w.tick(20000, 0) == 6 and w.tick(1, .99) == 8 and w.tick(0, 1) == 6
    assert not sql("SELECT has_table_privilege('aman_lecture','subject_keys','SELECT')")[0]
    assert not sql("SELECT has_table_privilege('aman_lecture','custody','UPDATE')")[0]
    for cause, code in validation.CODES.items():
        if cause == 'replay':
            continue
        b = lot(key=ec.generate_private_key(ec.SECP256R1()) if cause == 'key' else dev)
        if cause == 'structure':
            b['logs'][0]['status'] = True
        if cause in ('structure','pow'):
            while h.pow_ok(b['pow_challenge'], b['payload_hash'], b['pow_nonce'], 6):
                b['pow_nonce'] += 1
        if cause in ('structure','pow','hash'):
            b['logs'][0]['actor'] += 'x'
        if cause == 'signature':
            b['signature'] = lot()['signature']
        b['created_at'] = '2020-01-01T00:00:00Z'
        assert call(ingest,b,code=code)['cause'] == cause
        bid = b['batch_id']
        assert sql('SELECT count(*) FROM rejections WHERE batch_id=%s AND cause=%s', bid,cause) == (1,)
        for name in ('events','custody','outbox'):
            assert not sql(f'SELECT 1 FROM {name} WHERE batch_id=%s',bid)
        for node in nodes.values():
            assert not list(node.list_objects('logs',prefix=f'batches/{bid}'))
    print('OK ordre des refus, SQL, MinIO, droits Grafana')
    with ThreadPoolExecutor(16) as pool:
        b = lot()
        codes = list(pool.map(lambda _: call(ingest,b,code=None),range(16)))
        assert codes.count(202)==1 and codes.count(409)==15, codes
        assert sql('SELECT count(*) FROM events WHERE batch_id=%s',b['batch_id']) == (5,)
        lots = [lot(1) for _ in range(100)]
        assert all(x == 202 for x in pool.map(lambda x: call(ingest,x,code=None),lots))
    assert sql('SELECT count(*)=count(DISTINCT previous_hash) FROM custody')[0]
    print('OK 16 requetes identiques, 100 lots distincts avec 16 clients')
    wait(lambda: sql('SELECT count(*) FROM outbox')[0]==0, 45)

    # Sujet aleatoire reserve a ce test pour ne detruire aucune autre cle.
    b = lot()
    subject = str(uuid.uuid4())
    b['logs'][0]['subject_id'] = subject
    data = h.canonical_json(b['logs'])
    b['payload_hash'] = h.sha256_hex(data)
    b['signature'] = base64.b64encode(dev.sign(data,ec.ECDSA(hashes.SHA256()))).decode()
    b['pow_nonce'], _ = gen.find_pow(b['pow_challenge'], b['payload_hash'], 8)
    assert not gen.verify_batch(b)
    bid = b['batch_id']
    start = time.monotonic()
    call(ingest,b,code=202)
    wait(lambda: replicated(bid),5)
    print('Replication (s)',round(time.monotonic()-start,3))
    meta,root,prev,link,digest = sql('SELECT storage,merkle_root,previous_hash,current_hash,archive_sha256 FROM custody WHERE batch_id=%s',bid)
    leaves = h.merkle_leaves(b['logs'])
    assert root == h.merkle_root(leaves)
    assert link == h.custody_hash(prev,bid,b['payload_hash'],root,b['created_at'],b['source_module'],b['pow_nonce'],8)
    path = meta['n1']['key']
    clean = read(nodes['n1'],path)
    assert h.sha256_hex(clean) == digest
    hot = sql('SELECT json_agg(e)::text FROM events e WHERE batch_id=%s',bid)[0]
    for e in b['logs']:
        for value in ['HKDEV-',e['subject_id'],e['actor'],e['src_ip'],e['dst_ip']]:
            assert value not in hot and value.encode() not in clean
    for n in ('n2','n3'):
        assert read(nodes[n],path) == clean
        manifest = json.loads(read(nodes[n],meta[n]['manifest']['key']))
        assert manifest['leaves'] == [x.hex() for x in leaves] and manifest['object_sha256']==digest
        version = meta[n]['version_id']
        assert nodes[n].get_object_retention('logs',path,version_id=version).mode == 'COMPLIANCE'
        try:
            nodes[n].remove_object('logs',path,version_id=version)
        except S3Error as exc:
            assert exc.code in ('AccessDenied','InvalidRequest','MethodNotAllowed','ObjectLocked'), exc.code
        else:
            raise AssertionError('WORM')
        assert read(nodes[n],path,version) == clean
    print('OK WORM, contenu, masquage, Merkle et garde')
    q = '/forensics/search?q='+bid
    for name in headers:
        call(q,hdr={k:v for k,v in headers.items() if k!=name},code=403)
    masked = call(q,hdr=headers)
    assert masked['merkle_proof']['valid'] and not masked['log']['decrypted']
    assert call(q,hdr=headers|approvals)['log']['subject_id']==subject
    erase = '/privacy/erase/'+subject
    call(erase,{},auth|{'X-HK-Approval-A':cfg.approval_a},403)
    proof = call(erase,{},auth|approvals)['proof']
    assert call('/privacy/status/'+subject)['erased']
    assert sql('SELECT wrapped_key IS NULL AND destroyed_at IS NOT NULL FROM subject_keys WHERE subject_pseudo=%s',proof['subject_pseudo'])[0]
    assert call('/audit/access?action=erase',hdr=headers)['entries'][0]['current_hash']==proof['current_hash']
    erased = call(q,hdr=headers|approvals)
    assert not erased['log']['decrypted'] and erased['merkle_proof']['valid'] and erased['custody']['chain_valid']
    assert erased['custody']['current_hash']==link and erased['custody']['integrity_status']=='erased'
    for node in nodes.values():
        assert read(node,path)==clean
    print('OK acces, effacement et preuve')
    for name,obj in [('health-response',call('/health')),('storage-status',call('/storage/status')),('forensic-proof',masked)]:
        schema = json.loads(Path('/kit/contracts/'+name+'.schema.json').read_bytes())
        contrats(obj,schema,schema)
    metrics = call('/metrics')
    names = [line for f in Path('/kit/contracts').glob('metrics-*.txt') for line in f.read_text().splitlines() if line]
    assert len(names)==29 and all('# TYPE '+k+' ' in metrics for k in names)
    print('OK 29 metriques et 3 contrats')
    # Nouvelle version sur le seul lot synthetique, avec son propre checksum.
    write(nodes['n1'],'n1',path,clean[:-1]+bytes([clean[-1]^1]))
    delay = wait(lambda: sql("SELECT status='restored' FROM integrity_incidents WHERE batch_id=%s",bid)==(True,),15)
    assert read(nodes['n1'],path)==clean
    assert sql("SELECT details->>'source' FROM audit_log WHERE action='restore' AND details->>'batch_id'=%s",bid)==('n2',)
    print('Restauration automatique N2 vers N1 (s)',delay)
    call('/integrity/verify',{},code=403)
    result = call('/integrity/verify',{},auth)
    assert all(result['chains'].values()) and not result['unverified']
    print('PASS',result)


if __name__ == '__main__':
    check()
