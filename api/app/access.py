"""Recherche ciblée, contrôle des autorisations et crypto-effacement."""
import asyncio
import base64
import json
import re
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import hklib as h, audit, privacy, storage, validation
from .config import metrics as m

router = APIRouter()


def approved(r):
    s = r.app.state.settings
    return (audit.matches(r.headers.get('x-hk-approval-a'),s.approval_a)
            and audit.matches(r.headers.get('x-hk-approval-b'),s.approval_b))


def denial(r):
    headers = r.headers
    if headers.get('x-hk-role') != 'investigator':
        return 'role'
    if not headers.get('x-hk-case-id','').strip():
        return 'case'
    if not 20<=len(headers.get('x-hk-reason','').strip())<=300:
        return 'reason'
    if ('x-hk-approval-a' in headers or 'x-hk-approval-b' in headers) and not approved(r):
        return 'approval'
    if any(k in r.query_params for k in ('export','download','all','format')):
        return 'export'


async def deny(conn,r,cause,code=403):
    m.forensic_denials.labels(cause).inc()
    m.forensic_access.labels('denied').inc()
    action = 'export' if cause=='export' else 'forensic_denied'
    await audit.record(conn,action,'denied',{'cause':cause},r)
    return JSONResponse({'detail':cause},code)


async def get_body(st,conn,batch,meta,digest):
    waiting = await (await conn.execute('SELECT body FROM outbox WHERE batch_id=%s',(batch,))).fetchone()
    if waiting and h.sha256_hex(waiting[0])==digest:
        return waiting[0]
    for node in ('n1','n2','n3'):
        if node in meta:
            try:
                item = meta[node]
                blob = await asyncio.to_thread(storage.read,st.minio[node],item['key'],item['version_id'])
                if h.sha256_hex(blob)==digest:
                    return blob
            except Exception:
                continue


async def lookup(conn,q,offset):
    if validation.UUID.fullmatch(q):
        condition = '(e.log_id=%s OR e.batch_id=%s)'
        params = (q,q)
    elif re.fullmatch('[0-9a-f]{16}',q):
        condition = '(e.src_ip_pseudo=%s OR e.dst_ip_pseudo=%s)'
        params = (q,q)
    elif validation.HEX.fullmatch(q):
        condition = """(e.leaf_hash=%s OR e.batch_id IN (SELECT batch_id FROM custody WHERE
          payload_hash=%s OR merkle_root=%s OR current_hash=%s OR archive_sha256=%s))"""
        params = (q,)*5
    else:
        return None
    return await (await conn.execute("""SELECT e.log_id,e.batch_id,e.leaf_index,e.leaf_hash,e.subject_pseudo,
        e.content_masked,e.action,e.status,e.event_type,e.event_ts FROM events e WHERE """ + condition +
        " ORDER BY e.received_at DESC,e.batch_id,e.leaf_index LIMIT 1 OFFSET %s",(*params,offset))).fetchone()


@router.get('/forensics/search')
async def search(request: Request,q: str=''):
    st = request.app.state
    async with st.db.connection() as conn:
        reason = denial(request)
        if reason:
            return await deny(conn,request,reason)
        try:
            p = request.query_params
            offset = int(p.get('offset','0')) + int(p.get('page','1')) - 1
            if not 0<=offset<100 or any(not 1<=int(p.get(k,'1'))<=100 for k in ('limit','size','page_size','count')):
                return await deny(conn,request,'export',429)
        except ValueError:
            return await deny(conn,request,'export')
        q = q.strip().lower()
        if not (validation.UUID.fullmatch(q) or re.fullmatch('[a-f0-9]{16}|[a-f0-9]{64}',q)):
            return await deny(conn,request,'export')
        key = st.settings.hmac_key
        case = h.pseudonym(key,request.headers['x-hk-case-id'].strip())
        client = h.pseudonym(key,request.client.host if request.client else '')
        await conn.execute('SELECT pg_advisory_xact_lock(19,1)')
        count = await (await conn.execute("""SELECT count(*) FROM audit_log WHERE
            action IN ('forensic_search','decrypt') AND at>now()-interval '60 seconds'
            AND (case_id=%s OR details->>'client'=%s)""",(case,client))).fetchone()
        if count[0]>=50:
            return await deny(conn,request,'export',429)
        details = dict(client=client,query=h.pseudonym(key,q))
        row = await lookup(conn,q,offset)
        if not row:
            await audit.record(conn,'forensic_search','allowed',dict(details,found=False),request)
            m.forensic_access.labels('allowed').inc()
            return JSONResponse({'detail':'Aucun résultat'},404)
        log_id,batch,i,leaf,subject,masked,action,status,kind,ts = row
        info = await (await conn.execute("""SELECT original_id,source_module,received_at,storage,
            signature_valid,integrity_status,merkle_root,archive_sha256,previous_hash,current_hash,
            payload_hash,created_at,pow_nonce,pow_difficulty FROM custody WHERE batch_id=%s""",(batch,))).fetchone()
        original,source,received,meta,signed,integrity,root,digest,prev,current,payload,created,nonce,bits=info
        leaves = [bytes.fromhex(x[0]) async for x in await conn.execute(
            'SELECT leaf_hash FROM events WHERE batch_id=%s ORDER BY leaf_index',(batch,))]
        siblings = h.merkle_proof(leaves,i)
        proof = dict(leaf_hash=leaf,siblings=siblings,root=root,valid=h.verify_merkle_proof(leaf,siblings,root))
        chain = (await audit.chains(conn))['custody']
        log = dict(log_id=str(log_id),content=masked,action=action,status=status,event_type=kind,
                   timestamp=ts.isoformat(),decrypted=False)
        if subject is None:
            integrity='erased'
        elif approved(request):
            sealed = await (await conn.execute(
                'SELECT wrapped_key FROM subject_keys WHERE subject_pseudo=%s FOR SHARE',(subject,))).fetchone()
            if not sealed or not sealed[0]:
                integrity='erased'
            elif chain and proof['valid']:
                blob = await get_body(st,conn,batch,meta,digest)
                if not blob:
                    await audit.record(conn,'decrypt','failed',details,request)
                    return JSONResponse({'detail':'Archive indisponible'},503)
                cipher = AESGCM(privacy.unseal(privacy.master(st.settings),sealed[0],subject.encode()))
                enc = base64.b64decode(json.loads(blob)['logs'][i]['encrypted'])
                fields = json.loads(privacy.unseal(cipher,enc,f'{original}:{i}:{leaf}'.encode()))
                log.update(fields,decrypted=True)
        if integrity=='erased':
            log['content']='[ERASED]'
        custody = dict(batch_id=original,source_module=source,received_at=received.isoformat(),
            storage_nodes=sorted(meta),chain_valid=chain,signature_valid=signed,integrity_status=integrity,
            previous_hash=prev,current_hash=current,payload_hash=payload,created_at=created,
            pow_nonce=int(nonce),pow_difficulty=bits)
        await audit.record(conn,'decrypt' if log['decrypted'] else 'forensic_search','allowed',
                           dict(details,erased=integrity=='erased'),request)
        m.forensic_access.labels('allowed').inc()
        return dict(query=q,log=log,merkle_proof=proof,custody=custody,page=offset+1)


@router.post('/privacy/erase/{subject_id}')
async def erase(request: Request,subject_id:str):
    st = request.app.state
    async with st.db.connection() as conn:
        if not (audit.authorized(request) and approved(request)):
            await audit.record(conn,'erase','denied',{},request)
            m.forensic_denials.labels('approval').inc()
            m.privacy_erasure.labels('failed').inc()
            return JSONResponse({'detail':'Accès refusé'},403)
        s = h.pseudonym(st.settings.hmac_key,subject_id)
        row = await (await conn.execute("""SELECT wrapped_key,destroyed_at FROM subject_keys
                                           WHERE subject_pseudo=%s FOR UPDATE""",(s,))).fetchone()
        if not row:
            await audit.record(conn,'erase','failed',{'subject_pseudo':s},request)
            m.privacy_erasure.labels('failed').inc()
            return JSONResponse({'detail':'Sujet inconnu'},404)
        if row[1]:
            await audit.record(conn,'erase','success',dict(subject_pseudo=s,already=True),request)
            return dict(erased=True,already=True)
        ref = h.sha256_hex(row[0])
        await conn.execute("""UPDATE subject_keys SET wrapped_key=NULL,destroyed_at=clock_timestamp()
                              WHERE subject_pseudo=%s""",(s,))
        await conn.execute("""UPDATE events SET subject_pseudo=NULL,actor_pseudo=NULL,src_ip_pseudo=NULL,
                              dst_ip_pseudo=NULL WHERE subject_pseudo=%s""",(s,))
        receipt = await audit.record(conn,'erase','success',dict(subject_pseudo=s,key_ref=ref),request)
    m.privacy_erasure.labels('success').inc()
    return dict(erased=True,proof=receipt)


@router.get('/privacy/status/{subject_id}')
async def privacy_status(request: Request,subject_id:str):
    st = request.app.state
    async with st.db.connection() as conn:
        row = await (await conn.execute("""SELECT destroyed_at IS NOT NULL FROM subject_keys
            WHERE subject_pseudo=%s""",(h.pseudonym(st.settings.hmac_key,subject_id),))).fetchone()
        return dict(erased=bool(row and row[0]))


@router.get('/audit/access')
async def access(request:Request,action:str='',result:str='',case_id:str=''):
    st = request.app.state
    async with st.db.connection() as conn:
        if request.headers.get('x-hk-role')!='investigator':
            return await deny(conn,request,'role')
        try:
            limit = int(request.query_params.get('limit','50'))
            page = int(request.query_params.get('page','1'))
            if not 1<=limit<=100 or not 1<=page<=10000:
                return await deny(conn,request,'export')
        except ValueError:
            return await deny(conn,request,'export')
        from psycopg.rows import dict_row
        case = h.pseudonym(st.settings.hmac_key,case_id) if case_id else ''
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute("""SELECT * FROM audit_log WHERE (%s::text='' OR action=%s)
                AND (%s::text='' OR result=%s) AND (%s::text='' OR case_id=%s)
                ORDER BY seq DESC LIMIT %s OFFSET %s""",(action,action,result,result,case,case,limit,(page-1)*limit))
            entries = await cur.fetchall()
        await audit.record(conn,'audit_read','allowed',dict(page=page),request)
        return dict(entries=entries,page=page)
