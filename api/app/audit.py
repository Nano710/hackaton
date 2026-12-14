"""Deux chaînes indépendantes. Les motifs et dossiers restent pseudonymisés."""
from datetime import datetime, timezone
from hmac import compare_digest
from psycopg.types.json import Jsonb
from . import hklib as h
from .config import metrics as m


def matches(value, expected):
    return bool(expected) and compare_digest((value or '').encode(),expected.encode())


def authorized(request):
    return matches(request.headers.get('authorization'),'Bearer '+request.app.state.settings.jury_token)


def stamp(previous, at, action, role, case, reason, result, details):
    content = [at.astimezone(timezone.utc).isoformat(), action, role, case, reason, result, details]
    return h.sha256_hex(previous.encode() + h.canonical_json(content))


async def record(conn, action, result, details, request=None):
    role = case = reason = None
    if request:
        key = request.app.state.settings.hmac_key
        role = 'investigator' if request.headers.get('x-hk-role')=='investigator' else 'other'
        case,reason = [h.pseudonym(key,request.headers[k].strip()) if k in request.headers else None
                       for k in ('x-hk-case-id','x-hk-reason')]
    await conn.execute('SELECT pg_advisory_xact_lock(18,2)')
    row = await (await conn.execute('SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1')).fetchone()
    prev = row[0] if row else h.GENESIS_HASH
    now = datetime.now(timezone.utc)
    digest = stamp(prev,now,action,role,case,reason,result,details)
    await conn.execute("""INSERT INTO audit_log(at,action,role,case_id,reason,result,details,previous_hash,current_hash)
                         VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                       (now,action,role,case,reason,result,Jsonb(details),prev,digest))
    m.audit_entries.labels(action,result).inc()
    return dict(at=now.isoformat(),current_hash=digest,**details)


async def chains(conn):
    checks = (
        ('custody', h.custody_hash, """SELECT previous_hash, original_id, payload_hash,merkle_root,created_at,
            source_module,pow_nonce,pow_difficulty,current_hash FROM custody ORDER BY seq"""),
        ('audit', stamp, """SELECT previous_hash,at,action,role,case_id,reason,result,details,current_hash
                            FROM audit_log ORDER BY seq"""))
    status = {}
    for name, fn, sql in checks:
        prev = h.GENESIS_HASH
        valid = True
        async for row in await conn.execute(sql):
            if prev != row[0] or fn(*row[:-1]) != row[-1]:
                valid = False
                break
            prev = row[-1]
        status[name] = valid
        m.chain_valid.labels(name).set(int(valid))
    return status
