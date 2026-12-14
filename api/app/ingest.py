"""Ingestion transactionnelle. On ne répond 202 qu'après COMMIT."""
import time
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from . import hklib as h, privacy, validation as v
from .config import metrics as m

router = APIRouter()
window = v.Window()


def update_window(n=0):
    bits = window.tick(n)
    m.pow_window_events.set(window.count)
    m.pow_difficulty.set(bits)
    return bits


async def reject(request, b, cause):
    state = request.app.state
    batch = b.get('batch_id')
    source = b.get('source_module')
    if not isinstance(batch, str) or not v.UUID.fullmatch(batch):
        batch = None
    if not isinstance(source, str):
        source = ''
    ip = request.client.host if request.client else ''
    sender = h.pseudonym(state.settings.hmac_key, (source+'|'+ip).encode(errors='replace').decode())
    async with state.db.connection() as conn:
        await conn.execute("""INSERT INTO rejections(batch_id,sender_pseudo,cause,http_code)
                              VALUES (%s,%s,%s,%s)""", (batch,sender,cause,v.CODES[cause]))
    m.batches.labels('rejected').inc()
    m.rejections.labels(cause).inc()
    return JSONResponse({'cause':cause}, v.CODES[cause])


async def store(conn, state, b, leaves):
    batch = b['batch_id']
    # Un verrou par identifiant puis, en toute fin, un seul verrou pour la tête.
    # Deux instructions distinctes pour lire un instantane APRES le verrou.
    async with conn.pipeline():
        await conn.execute('SELECT pg_advisory_xact_lock(17,hashtext(lower(%s)))', (batch,))
        replay = await conn.execute('SELECT 1 FROM custody WHERE batch_id=%s', (batch,))
    if await replay.fetchone():
        return None
    secret = state.settings.hmac_key
    pseudo = privacy.pseudonymizer(secret)
    aliases = {s: pseudo(s) for s in {e['subject_id'] for e in b['logs']}}
    subjects = [aliases[e['subject_id']] for e in b['logs']]
    keys = await privacy.load_keys(conn, privacy.master(state.settings), subjects)
    rows, body, stats = privacy.encode(b,leaves,subjects,keys,secret)
    root, digest = h.merkle_root(leaves), h.sha256_hex(body)
    manifest = h.canonical_json(dict(batch_id=batch, leaves=[x.hex() for x in leaves],
        merkle_root=root, payload_hash=b['payload_hash'], object_sha256=digest))
    async with conn.cursor() as cur:
        async with cur.copy("""COPY events(log_id,batch_id,event_ts,source_type,source_node,src_ip_pseudo,
            dst_ip_pseudo,subject_pseudo,actor_pseudo,action,status,event_type,content_masked,leaf_index,
            leaf_hash) FROM STDIN""") as copy:
            await copy.write(rows)
    async with conn.pipeline():
        await conn.execute('SELECT pg_advisory_xact_lock(18,1)')
        head = await conn.execute('SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1')
    prev = await head.fetchone()
    parent = prev[0] if prev else h.GENESIS_HASH
    link = h.custody_hash(parent,batch,b['payload_hash'],root,b['created_at'],b['source_module'],
                          b['pow_nonce'],b['pow_difficulty'])
    await conn.execute("""WITH accepted AS (INSERT INTO custody(batch_id,source_module,key_fingerprint,created_at,event_count,
        payload_hash,merkle_root,previous_hash,current_hash,signature_valid,pow_nonce,pow_difficulty,
        archive_sha256,signature_b64,original_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,true,%s,%s,%s,%s,%s) RETURNING batch_id)
        INSERT INTO outbox(batch_id,body,manifest) SELECT batch_id,%s,%s FROM accepted""",
        (batch,b['source_module'],state.settings.generator_key_fingerprint,b['created_at'],len(leaves),
         b['payload_hash'],root,parent,link,b['pow_nonce'],b['pow_difficulty'],digest,b['signature'],batch,body,manifest))
    return stats, (body, manifest)


@router.post('/ingest/batch')
async def receive(request: Request):
    state = request.app.state
    buf = bytearray()
    async for part in request.stream():
        buf.extend(part)
        if len(buf) > 20_000_000:
            return await reject(request, {}, 'structure')
    start = time.perf_counter()
    b = v.parse(buf)
    n = len(b['logs']) if type(b.get('logs')) is list else 0
    bits = update_window(n)
    m.logs_received.inc(n)
    cause, leaves = v.check(b,bits,state.settings.generator_key_fingerprint,state.key)
    if cause != 'structure':
        m.pow_validations.labels('rejected' if cause == 'pow' else 'accepted').inc()
    if cause:
        return await reject(request,b,cause)
    async with state.ingestions, state.db.connection() as conn:
        stored = await store(conn,state,b,leaves)
    if stored is None:
        return await reject(request,b,'replay')
    # Apres COMMIT : les copieurs reprennent ces octets sans les relire trois fois en base.
    stats, blob = stored
    if len(state.cache) < 1000:
        state.cache[b['batch_id'].lower()] = [*blob, set(state.signals)]
    m.ingestion_seconds.observe(time.perf_counter()-start)
    m.logs_accepted.inc(n)
    m.batches.labels('accepted').inc()
    for kind,count in stats.items():
        m.secret_redactions.labels(kind).inc(count)
    for signal in state.signals.values():
        signal.set()
    return JSONResponse({'batch_id':b['batch_id'],'accepted':n}, 202)
