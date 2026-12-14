"""Campagnes sur le projet de laboratoire exclusivement. Depuis la racine AMAN."""
import json
import math
import re
import subprocess as sp
import sys
import time
import threading
from collections import defaultdict
from pathlib import Path

project='hk2026-aman-labo'
base=Path('tmp/mesures')
base.mkdir(parents=True,exist_ok=True)


def commande(*args,stdin=None):
    return sp.check_output(['docker',*args],input=stdin,text=True,encoding='utf8').strip()


ids={}
for ligne in commande('ps','--no-trunc','--filter','label=com.docker.compose.project='+project,
                      '--format','{{.Names}} {{.ID}}').splitlines():
    nom,ident=ligne.split()
    assert nom.startswith(project+'-') and re.fullmatch('[0-9a-f]{64}',ident)
    ids[nom[len(project)+1:-2]]=ident
assert len(ids)==11, list(ids)


def sql(query):
    return commande('exec','-i',ids['hot'],'sh','-c','psql -XAtq -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"',stdin=query)


def stats_sql():
    # Les textes SQL et leurs parametres ne quittent pas la base.
    result=sql("""SELECT CASE
      WHEN query ILIKE '%pg_stat_statements%' THEN 'profil'
      WHEN query ILIKE '%pg_advisory_xact_lock%' THEN 'verrous'
      WHEN query ILIKE 'COPY events%' THEN 'copy'
      WHEN query ILIKE 'COMMIT%' THEN 'commit'
      WHEN query ILIKE '%subject_keys%' AND query ILIKE '%FOR SHARE%' THEN 'cles'
      WHEN query ILIKE 'WITH accepted%' THEN 'garde'
      WHEN query ILIKE '%outbox%' OR query ILIKE 'UPDATE custody SET storage%' THEN 'replication'
      WHEN query ILIKE '%pg_stat_%' OR query ILIKE '%approximate_row_count%' OR query ILIKE '%hypertable_size%'
        OR query ILIKE '%content_masked ~%' OR query ILIKE '%count(%' THEN 'suivi'
      ELSE 'autres' END AS groupe, sum(calls), round(sum(total_exec_time)::numeric,3),
      sum(wal_bytes) FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) GROUP BY 1;""")
    return {x[0]:list(map(float,x[1:])) for x in (l.split('|') for l in result.splitlines())}


def quantiles(v):
    v=sorted(v)
    return [len(v)]+[round(x,3) for x in (sum(v)/len(v),v[math.ceil(len(v)*.5)-1],v[math.ceil(len(v)*.99)-1],max(v))]


def sonde(stop,ech):
    # Lecture des compteurs cumulatifs cgroup v2 des seuls conteneurs du labo.
    proc=sp.Popen(['docker','exec','-i',ids['cadvisor'],'sh'],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
    proc.stdin.reconfigure(newline="\n")
    lignes=[]
    for service,ident in ids.items():
        lignes.append("cd /sys/fs/cgroup/docker/"+ident+""" && awk '/^usage_usec / {c=$2} FILENAME=="memory.current" {m=$1} FILENAME=="io.stat" {for(i=2;i<=NF;i++){split($i,a,"="); if(a[1]=="rbytes")r+=a[2];if(a[1]=="wbytes")w+=a[2]}} END{printf "%.0f %.0f %.0f %.0f\\n",c,m,r,w}' cpu.stat memory.current io.stat""")
    try:
        while not stop.is_set():
            t=time.time()
            proc.stdin.write('\n'.join(lignes)+'\n')
            proc.stdin.flush()
            snapshot={k:list(map(int,proc.stdout.readline().split())) for k in ids}
            assert all(len(row)==4 for row in snapshot.values())
            ech.append(((time.time()+t)/2,snapshot))
            stop.wait(.48)
    finally:
        proc.stdin.close()
        proc.wait()


def ressources(samples):
    d={}
    t=samples[-1][0]-samples[0][0]
    for k in ids:
        a=samples[0][1][k]
        b=samples[-1][1][k]
        d[k]=[round((b[0]-a[0])/1e6,4),round(max(s[k][1] for _,s in samples)/2**20,2),
              b[2]-a[2],b[3]-a[3]]
    return dict(duree=round(t,3),services=d,cpu_s=round(sum(x[0] for x in d.values()),4),
                pic_mio=round(max(sum(v[1] for v in s.values()) for _,s in samples)/2**20,2))


def campagne(label,rate,duree):
    debut=round(time.time())
    avant=stats_sql()
    ech=[]
    stop=threading.Event()
    th=threading.Thread(target=sonde,args=(stop,ech),daemon=True)
    th.start()
    try:
        time.sleep(1)
        if rate:
            kit=Path('../Phase 1 HK_2026/KIT').resolve()
            tests=Path('tests').resolve()
            raw=commande('run','--rm','--pull','never','--network',project+'_data','--env-file','.env',
                '-v',f'{kit}:/kit:ro','-v',f'{tests}:/tests:ro','hk2026-aman/profil:local','python','-B',
                '/tests/client_profil.py',str(rate),str(duree))
            info,fin=map(json.loads,raw.splitlines())
            info.update(fin)
            print(label,info,flush=True)
        else:
            info={'premier_envoi':time.time()}
            time.sleep(duree)
            info['fin_copies']=time.time()
        time.sleep(1)
    finally:
        stop.set()
        th.join(5)
    apres=stats_sql()
    delta={k:[round(x-y,3) for x,y in zip(v,avant.get(k,[0]*3))] for k,v in apres.items()}
    def proche(timestamp):
        return min(range(len(ech)),key=lambda i:abs(ech[i][0]-timestamp))
    a,b=proche(info['premier_envoi']),proche(info['fin_copies'])
    assert b>a,(ech[0][0],info['premier_envoi'])
    conso=ressources(ech[a:b+1])
    (base/(label+'_brut.json')).write_text(json.dumps(dict(client=info,ressources=conso,sql=delta)))
    logs=commande('logs','--since',str(debut),ids['api'])
    temps=defaultdict(list)
    ages=[]
    for ligne in logs.splitlines():
        if ligne.startswith('AGE '):
            ages.append(float(ligne.split()[1]))
        if ligne.startswith('MESURE '):
            _,key,val=ligne.split()
            temps[key].append(float(val))
    mesures={k:quantiles(v) for k,v in temps.items()}
    if ages:
        info.update(age_controle=[ages[0],ages[-1],min(ages),max(ages)],expires_controle=sum(v>=120 for v in ages))
    bilan=dict(client=info,ressources=conso,sql=delta,ms=mesures)
    (base/(label+'.json')).write_text(json.dumps(bilan,indent=2))
    print('CPU',conso['cpu_s'],'pic',conso['pic_mio'],'duree',conso['duree'],'ms',mesures,flush=True)


for arg in sys.argv[1:]:
    label,rate,duree=arg.split('/')
    campagne(label,int(rate),int(duree))
