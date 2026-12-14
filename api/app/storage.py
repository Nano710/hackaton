"""File de réplication durable, vérification et réparation des objets N1."""
import asyncio
import base64
import hashlib
import io
import logging
import time
from datetime import datetime,timezone
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from minio.error import S3Error
from psycopg.types.json import Jsonb
from . import audit, hklib as h
from .config import BUCKET,NODES,metrics as m

router = APIRouter()
log = logging.getLogger('uvicorn.error')


def read(client, path, version=None):
    response = client.get_object(BUCKET,path,version_id=version)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def write(client,node,path,data):
    try:
        digest = hashlib.sha256(data).digest()
        checksum = {'x-amz-sdk-checksum-algorithm':'SHA256',
                    'x-amz-checksum-sha256':base64.b64encode(digest).decode()}
        obj = client.put_object(BUCKET,path,io.BytesIO(data),len(data),content_type='application/json',
                                metadata=checksum)
        m.replication_writes.labels(node,'ok').inc()
        return dict(key=path,version_id=obj.version_id,etag=obj.etag,sha256=digest.hex())
    except Exception:
        m.replication_writes.labels(node,'failed').inc()
        raise


def send(client,node,item,verify):
    batch,body,manifest,age = item
    path = f'batches/{batch}.json'
    meta = write(client,node,path,body)
    if node!='n1':
        meta['manifest'] = write(client,node,f'manifests/{batch}.json',manifest)
    # MinIO refuse deja toute ecriture dont le SHA-256 annonce ne correspond pas (XAmzContentChecksumMismatch).
    # Relecture complete seulement en reprise apres panne ou echec.
    if verify:
        for entry in (meta,meta.get('manifest')):
            if entry and h.sha256_hex(read(client,entry['key'],entry['version_id'])) != entry['sha256']:
                raise ValueError('Échec de relecture')
    return meta


async def backlog(st,node):
    async with st.db.connection() as conn:
        count,age = await (await conn.execute("""SELECT count(*),coalesce(
            extract(epoch FROM clock_timestamp()-min(queued_at)),0) FROM outbox WHERE %s=ANY(pending)""",
            (node,))).fetchone()
    st.lag[node] = max(0,float(age))
    m.replication_lag.labels(node).set(st.lag[node])
    m.replication_pending.labels(node).set(count*(1 if node=='n1' else 2))


async def replicate(st,node):
    signal = st.signals[node]
    recovering = True
    while True:
        try:
            signal.clear()
            async with st.db.connection() as conn:
                cached = [k for k,v in st.cache.items() if node in v[2]]
                rows = await (await conn.execute("""SELECT batch_id,
                    CASE WHEN batch_id=ANY(%s::uuid[]) THEN NULL ELSE body END,
                    CASE WHEN batch_id=ANY(%s::uuid[]) THEN NULL ELSE manifest END,
                    extract(epoch FROM clock_timestamp()-queued_at) FROM outbox
                    WHERE %s=ANY(pending) ORDER BY queued_at LIMIT 12""",(cached,cached,node))).fetchall()
            # Corps absent de la reponse SQL : il est en memoire depuis le COMMIT de l'ingestion.
            rows = [(r[0],*st.cache[str(r[0])][:2],r[3]) if r[1] is None else r for r in rows]
            if not rows:
                recovering = False
                st.recovery.discard(node)
                st.lag[node] = 0
                m.replication_lag.labels(node).set(0)
                m.replication_pending.labels(node).set(0)
                try:
                    await asyncio.wait_for(signal.wait(),3)
                except TimeoutError:
                    pass
                continue
            results = await asyncio.gather(*(asyncio.to_thread(send,st.minio[node],node,item,recovering or node in st.recovery)
                                             for item in rows),return_exceptions=True)
            # Le meme ordre de verrouillage sur chaque noeud evite les cycles.
            copies = []
            for row, meta in zip(rows, results):
                if isinstance(meta, Exception):
                    log.warning("Copie %s : %s %s", node, type(meta).__name__, getattr(meta,"code",""))
                else:
                    copies.append((row[0], Jsonb({node: meta})))
            failed = len(copies) != len(rows)
            for batch,_ in copies:
                entry = st.cache.get(str(batch))
                if entry:
                    entry[2].discard(node)
                    if not entry[2]:
                        st.cache.pop(str(batch),None)
            if copies:
                copies.sort()
                async with st.db.connection() as conn:
                    # executemany utilise le pipeline libpq. Une seule purge par groupe.
                    async with conn.cursor() as cur:
                        await cur.executemany(
                            "UPDATE custody SET storage=storage || %s WHERE batch_id=%s",
                            [(meta, batch) for batch, meta in copies])
                        await cur.executemany(
                            "UPDATE outbox SET pending=array_remove(pending,%s) WHERE batch_id=%s",
                            [(node, batch) for batch, _ in copies])
                        await cur.execute("DELETE FROM outbox WHERE batch_id=ANY(%s) AND cardinality(pending)=0",
                                          ([batch for batch, _ in copies],))
            await backlog(st,node)
            if failed:
                m.storage_healthy.labels(node).set(0)
                recovering = True
                await asyncio.sleep(2)
            else:
                m.storage_healthy.labels(node).set(1)
        except Exception as exc:
            log.warning('Réplication %s : %s',node,type(exc).__name__)
            recovering = True
            await asyncio.sleep(2)


def inventory(client,node):
    info = dict(healthy=False,object_count=0,size_bytes=0,object_lock_mode=None)
    try:
        if node!='n1':
            info['object_lock_mode'] = client.get_object_lock_config(BUCKET).mode
        for obj in client.list_objects(BUCKET,recursive=True):
            info['object_count'] += 1
            info['size_bytes'] += obj.size
        info['healthy'] = True
    except Exception:
        pass
    return info


@router.get('/storage/status')
async def status(request: Request):
    st = request.app.state
    result = await asyncio.gather(*(asyncio.to_thread(inventory,st.minio[n],n) for n in NODES))
    return dict(timestamp=datetime.now(timezone.utc).isoformat(),
                nodes={n:dict(info,replication_lag_seconds=st.lag[n]) for n,info in zip(NODES,result)})


async def inspect_one(st,row):
    batch,expected,meta,previous = row
    path = meta['n1']['key']
    try:
        digest = h.sha256_hex(await asyncio.to_thread(read,st.minio['n1'],path))
        m.integrity_objects_verified.inc()
    except S3Error as exc:
        if exc.code not in ('NoSuchKey','NoSuchObject','NoSuchVersion'):
            raise
        digest = None
    if digest == expected and previous!='corrupt':
        return batch
    if digest != expected:
        async with st.db.connection() as conn:
            inserted = await (await conn.execute("""INSERT INTO integrity_incidents(batch_id,node,object_key,
                expected_sha256,found_sha256) VALUES (%s,'n1',%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id""",
                (batch,path,expected,digest))).fetchone()
            if inserted:
                await conn.execute("UPDATE custody SET integrity_status='corrupt' WHERE batch_id=%s",(batch,))
                await audit.record(conn,'integrity_incident','success',dict(batch_id=str(batch),incident=inserted[0]))
                m.integrity_incidents.inc()
    for source in ('n2','n3'):
        if source not in meta:
            continue
        try:
            clean = await asyncio.to_thread(read,st.minio[source],path,meta[source]['version_id'])
            if h.sha256_hex(clean) != expected:
                continue
            restored = await asyncio.to_thread(write,st.minio['n1'],'n1',path,clean)
            if h.sha256_hex(await asyncio.to_thread(read,st.minio['n1'],path)) != expected:
                continue
        except Exception:
            continue
        async with st.db.connection() as conn:
            await conn.execute("""UPDATE custody SET storage=storage || %s,integrity_status='restored',
                last_verified_at=clock_timestamp() WHERE batch_id=%s""",(Jsonb({'n1':restored}),batch))
            await conn.execute("""UPDATE integrity_incidents SET status='restored',resolved_at=clock_timestamp()
                WHERE batch_id=%s AND status='open'""",(batch,))
            await audit.record(conn,'restore','success',dict(batch_id=str(batch),source=source,target='n1'))
        m.restorations.labels(source,'n1').inc()
        return batch
    return None


async def verify(st, full=False):
    async with st.verify_lock:
        start = time.monotonic()
        async with st.db.connection() as conn:
            chains = await audit.chains(conn)
            rows = await (await conn.execute("""SELECT batch_id,archive_sha256,storage,integrity_status
                FROM custody WHERE storage ? 'n1' ORDER BY seq DESC""")).fetchall()
        # L'ETag ne sert qu'à planifier les relectures. La référence est le SHA-256 en base.
        if not full and len(rows)>96:
            def listing():
                return {o.object_name:o.etag for o in st.minio['n1'].list_objects(BUCKET,prefix='batches/',recursive=True)}
            current = await asyncio.to_thread(listing)
            rotate = st.rotate % len(rows)
            st.rotate = rotate + 48
            rows = [row for i,row in enumerate(rows) if i<48 or rotate<=i<rotate+48 or row[3]=='corrupt'
                    or current.get(row[2]['n1']['key'])!=row[2]['n1']['etag']]
        checked = []
        for i in range(0,len(rows),8):
            results = await asyncio.gather(*(inspect_one(st,row) for row in rows[i:i+8]),return_exceptions=True)
            checked.extend(x for x in results if x and not isinstance(x,Exception))
        async with st.db.connection() as conn:
            if checked:
                # Verrous pris dans l'ordre des batch_id, comme les copieurs : pas d'interblocage.
                await conn.execute("""UPDATE custody SET last_verified_at=clock_timestamp(),
                    integrity_status=CASE WHEN integrity_status='pending' THEN 'valid' ELSE integrity_status END
                    FROM (SELECT batch_id FROM custody WHERE batch_id=ANY(%s) ORDER BY batch_id FOR UPDATE) locked
                    WHERE custody.batch_id=locked.batch_id""",(checked,))
        now = time.time()
        if not rows or checked:
            m.integrity_last_verification.set(now)
            st.last_check = now
        m.integrity_verification_seconds.observe(time.monotonic()-start)
        st.summary = dict(chains=chains,checked=len(checked),unverified=len(rows)-len(checked))
        return st.summary


async def monitor(st):
    interval = max(1,min(10,st.settings.integrity_interval_s))
    while True:
        start = time.monotonic()
        try:
            await verify(st)
        except Exception as exc:
            log.warning('Contrôle : %s',type(exc).__name__)
        await asyncio.sleep(max(0.5,interval-time.monotonic()+start))


@router.get('/integrity/status')
async def integrity_status(request: Request):
    st = request.app.state
    async with st.db.connection() as conn:
        total,opened,done = await (await conn.execute("""SELECT count(*),count(*) FILTER (WHERE status='open'),
            count(*) FILTER (WHERE status='restored') FROM integrity_incidents""")).fetchone()
    return dict(last_verification=st.last_check,incidents=total,open_incidents=opened,restorations=done,**st.summary)


@router.post('/integrity/verify')
async def immediate(request: Request):
    st = request.app.state
    if not audit.authorized(request):
        async with st.db.connection() as conn:
            await audit.record(conn,'verify','denied',{},request)
        return JSONResponse({'detail':'Accès refusé'},403)
    return await verify(st,full=True)
