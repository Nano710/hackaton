"""Bilan SQL en lecture seule. A transmettre a python sur stdin dans le service api."""
import psycopg
from app.config import Settings
from app import hklib
from app.audit import stamp

with psycopg.connect(Settings().db_dsn) as conn:
    conn.execute('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY')
    def lire(sql):
        return conn.execute(sql).fetchone()
    print('Lots, parents distincts, evenements, copies triples, attentes, lignes hot',
          lire("""SELECT count(*),count(DISTINCT previous_hash),sum(event_count),
                    count(*) FILTER(WHERE storage ?& ARRAY['n1','n2','n3']),
                    (SELECT count(*) FROM outbox),(SELECT count(*) FROM events) FROM custody"""))
    print('Evenements avec marqueur DEV ou adresse IP en clair',
          lire("""SELECT count(*) FROM events WHERE content_masked LIKE '%HKDEV-%'
                  OR src_ip_pseudo LIKE '%.%' OR dst_ip_pseudo LIKE '%.%'
                  OR subject_pseudo LIKE 'subject-%' OR actor_pseudo LIKE 'user-%'""")[0])
    print('Cles detruites, dont encore lisibles',lire("""SELECT count(*),count(wrapped_key)
                FROM subject_keys WHERE destroyed_at IS NOT NULL"""))
    print('Incidents, ouverts, clos',lire("""SELECT count(*),count(*) FILTER (WHERE status='open'),
        count(resolved_at) FROM integrity_incidents"""))
    for name,fn,cols in [
        ('custody',hklib.custody_hash,'original_id,payload_hash,merkle_root,created_at,source_module,pow_nonce,pow_difficulty'),
        ('audit_log',stamp,'at,action,role,case_id,reason,result,details')]:
        prev = hklib.GENESIS_HASH
        total = 0
        for row in conn.execute(f'SELECT previous_hash,{cols},current_hash FROM {name} ORDER BY seq'):
            assert row[0]==prev and row[-1]==fn(*row[:-1])
            prev=row[-1]
            total+=1
        print(name,'valide',total)
    print('Refus par cause',conn.execute("SELECT cause,count(*) FROM rejections GROUP BY cause").fetchall())
    print('Audit par action',conn.execute("SELECT action,result,count(*) FROM audit_log GROUP BY action,result").fetchall())
