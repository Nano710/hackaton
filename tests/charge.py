"""Mesures depuis un client externe au projet, sur le reseau local Docker."""
import concurrent.futures
import json
import sys
import threading
import time
import uuid
from collections import Counter
from datetime import datetime,timezone
from urllib.request import urlopen

sys.path.insert(0,'/kit/generator-dev')
import hk2026_generator as gen

base='http://api:8080'
url=base+'/ingest/batch'
key=gen.derive_dev_private_key()


def mesures():
    with urlopen(base+'/metrics',timeout=8) as response:
        raw=response.read().decode()
    return {line.split()[0]:float(line.split()[1]) for line in raw.splitlines()
            if line.startswith(('hk_ingestion_seconds','hk_replication_lag','hk_pow_difficulty',
                                'process_cpu_seconds_total','hk_replication_pending_objects','hk_pow_window_events'))}


def pic(seed, duree):
    lots=[]
    for i in range(duree * 100):
        b=gen.generate_batch(seed=seed+i,count=500,scenario='ddos',created_at=datetime.now(timezone.utc),
                             difficulty=8,private_key=key)
        if i%5:
            # Chercher un nonce qui echoue meme a 6 bits.
            while gen.pow_digest(b['pow_challenge'],b['payload_hash'],b['pow_nonce'])[0]<4:
                b['pow_nonce']+=1
        lots.append(json.dumps(b,ensure_ascii=False).encode())
    depart=time.monotonic()
    def envoyer(i):
        time.sleep(max(0,depart+i/100-time.monotonic()))
        return (i%5==0,gen._post(url,lots[i],20)[0])
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        result=Counter(pool.map(envoyer,range(len(lots))))
    print('Pic 50000/s (cible), (PoW valide, HTTP)',result,'duree',round(time.monotonic()-depart,3))


def essai(rate,duree):
    seed=uuid.uuid4().int >> 96
    avant=mesures()
    fin=threading.Event()
    echantillons=[]
    sante=[]
    def suivre():
        while not fin.wait(.45):
            try:
                t=time.monotonic()
                with urlopen(base+'/health',timeout=5) as r:
                    state=json.load(r)['status']
                sante.append((round(time.monotonic()-t,3),state))
            except OSError:
                sante.append((round(time.monotonic()-t,3),'erreur'))
            try:
                echantillons.append(mesures())
            except OSError:
                print('Echantillon de metriques indisponible')
    thread=threading.Thread(target=suivre)
    thread.start()
    try:
        if rate==50000:
            pic(seed,duree)
        else:
            print(gen.run_load(url=url,rate=rate,duration=duree,batch_size=500,seed=seed,
                               scenario='mixed',difficulty=8,workers=32,timeout=20,private_key=key))
    finally:
        fin.set()
        thread.join()
    apres=mesures()
    print('Seuil serveur <=50ms / acceptes',int(apres['hk_ingestion_seconds_bucket{le="0.05"}']-avant['hk_ingestion_seconds_bucket{le="0.05"}']),
          int(apres['hk_ingestion_seconds_count']-avant['hk_ingestion_seconds_count']),
          'CPU API (s)',round(apres['process_cpu_seconds_total']-avant['process_cpu_seconds_total'],3))
    print('Maximum sante (s)',max(sante,default=None),'etats',Counter(x[1] for x in sante))
    for k in ('hk_pow_difficulty','hk_pow_window_events','hk_replication_lag'):
        print(k,'max observe',max(v for d in echantillons+[apres] for name,v in d.items() if name.startswith(k)))
    debut=time.monotonic()
    time.sleep(1.2)
    while any(v for k,v in mesures().items() if k.startswith('hk_replication_pending_objects')):
        if time.monotonic()-debut>120:
            raise TimeoutError('File non vide')
        time.sleep(1)
    print('File vide constatee apres (s)',round(time.monotonic()-debut,2),'PoW',mesures()['hk_pow_difficulty'])


for arg in sys.argv[1:]:
    essai(*map(int,arg.split('/')))
