"""Mesurer le client officiel sans modifier ses fichiers ni les lots."""
import threading
import time
import sys
import json
import uuid
import math
import re
from datetime import datetime
from urllib.request import urlopen

sys.path.extend(['/kit/generator-dev','/srv'])
import hk2026_generator as gen

rate, duration = map(int,sys.argv[1:])
post = gen._post
seed = uuid.uuid4().int >> 96
observations = []
base='http://api:8080'
start = time.time()


def quantiles(values):
    if not values:
        return {}
    v=sorted(values)
    return {k:round(x,4) for k,x in [('moy',sum(v)/len(v)),('p50',v[math.ceil(len(v)*.5)-1]),
                                     ('p99',v[math.ceil(len(v)*.99)-1]),('max',v[-1])]}


def mesurer(url,payload,timeout):
    # Le challenge DEV contient la graine du lot. Lire uniquement le prefixe.
    head=payload[:1600]
    i=int(re.search(rb'hk2026-dev-(\d+)-',head)[1])-seed*1000003
    created=datetime.fromisoformat(re.search(rb'"created_at":\s*"([^"]+)"',head)[1].decode()).timestamp()
    t=time.time()
    status,lat=post(url,payload,timeout)
    observations.append((t,i,t-created,status,lat))
    return status,lat


stop=threading.Event()
sante=[]
lags=[]
incidents=[]
def suivre():
    while not stop.wait(.5):
        t=time.time()
        try:
            with urlopen(base+'/health',timeout=4) as r:
                sante.append((t,time.time()-t,json.load(r)['status']))
            with urlopen(base+'/metrics',timeout=5) as r:
                lags.extend(float(l.split()[1]) for l in r if l.startswith(b'hk_replication_lag_seconds{'))
        except OSError:
            incidents.append(time.time())
th=threading.Thread(target=suivre,daemon=True)
th.start()
gen._post=mesurer
r=gen.run_load(url=base+'/ingest/batch',rate=rate,duration=duration,batch_size=500,
               seed=seed,scenario='mixed',difficulty=8,workers=32,timeout=20,
               private_key=gen.derive_dev_private_key())
fin=time.time()
observations.sort()
first=observations[0][0]
r.update(seed=seed, preparation_s=round(first-start,4),age_premier_s=observations[0][2],
         age_dernier_s=observations[-1][2],retard_client_s=quantiles([t-first-i*500/rate for t,i,*_ in observations]),
         ages_422=quantiles([a for _,_,a,c,_ in observations if c==422]),
         deja_expires=sum(a>=120 for _,_,a,_,_ in observations),
         premier_envoi=first,derniere_reponse=fin)
print(json.dumps(r),flush=True)
# Inclure la vidange effective des files dans le cout par evenement.
import psycopg
from app.config import Settings
with psycopg.connect(Settings().db_dsn,autocommit=True) as db:
    while db.execute('SELECT EXISTS (SELECT 1 FROM outbox)').fetchone()[0]:
        if time.time()-fin>180:
            raise TimeoutError('File non vide')
        time.sleep(.3)
end=time.time()
stop.set()
th.join()
print(json.dumps(dict(fin_copies=end,vidange_s=round(end-fin,3),
        health_s=quantiles([v for t,v,_ in sante if first<=t<=fin]),
        sondes=sum(first<=t<=fin for t,_,_ in sante),erreurs_sondes=len(incidents),
        non_healthy=sum(s!='healthy' for _,_,s in sante),lag_max=max(lags,default=None))),flush=True)
