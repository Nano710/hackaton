"""Controle local et borne de la fenetre PoW sur des lots publics invalides."""
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from verifier import BASE, lot


def lire():
    with urlopen(BASE+'/metrics',timeout=3) as rep:
        mesures = dict(line.split() for line in rep.read().decode().splitlines()
                       if line.startswith(('hk_pow_window_events ','hk_pow_difficulty ')))
    return int(float(mesures['hk_pow_window_events'])), int(float(mesures['hk_pow_difficulty']))


def envoyer(corps):
    req = Request(BASE+'/ingest/batch', corps, {'Content-Type':'application/json'})
    try:
        with urlopen(req, timeout=5) as rep:
            return rep.status
    except HTTPError as exc:
        with exc:
            assert json.load(exc)['cause']=='pow'
            return exc.code


if __name__=='__main__':
    assert lire()==(0,6), 'Fenetre non vide, attendre la fin de la charge'
    # L'enveloppe 07 est deja invalide en PoW. Sa preuve doit echouer avant le hash.
    lots=[]
    for _ in range(60):
        b=lot('07')
        b['logs']=(b['logs']*500)[:500]
        lots.append(json.dumps(b,ensure_ascii=False,separators=(',',':')).encode())
    with ThreadPoolExecutor(12) as pool:
        debut=time.monotonic()
        resultats=[pool.submit(envoyer,corps) for corps in lots]
        while time.monotonic()-debut<2:
            n,d=lire()
            if n>20000 and d==8:
                print('Fenetre, bits, delai depuis le premier envoi (s)',n,d,round(time.monotonic()-debut,3))
                break
            time.sleep(.03)
        else:
            raise TimeoutError('Bascule non observee')
        assert all(f.result()==429 for f in resultats)
    time.sleep(1.1)
    assert lire()==(0,6)
    print('60 refus PoW et retour a 6 bits')
