"""Lecture des requetes reelles des 42 cases, sans modifier Grafana."""
import json
import math
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

port = next(x.split('=',1)[1] for x in Path('.env').read_text().splitlines()
            if x.startswith('HK_GRAFANA_PORT='))
base = 'http://127.0.0.1:'+port+'/api/'


def lire(panel):
    cible = panel['targets'][0]
    if 'expr' in cible:
        expr = cible['expr'].replace('$__range','30m')
        url = base+'datasources/proxy/uid/hk-prometheus/api/v1/query?'+urlencode({'query':expr})
        series = json.load(urlopen(url,timeout=6))['data']['result']
        return [float(s['value'][1]) for s in series]
    query = dict(cible, datasource=panel['datasource'])
    body = json.dumps({'queries':[query], 'from':'now-30m','to':'now'}).encode()
    req = Request(base+'ds/query',body,{'Content-Type':'application/json'})
    result = json.load(urlopen(req,timeout=6))['results']['A']
    return result['frames'][0]['data']['values'][0]


for path in sorted(Path('monitoring/grafana/jury').glob('*.json')):
    chiffres = []
    for panel in json.loads(path.read_bytes())['panels'][2:8]:
        try:
            valeurs = lire(panel)
            chiffres.append(round(valeurs[0],4) if valeurs and math.isfinite(valeurs[0]) else None)
        except Exception as exc:
            chiffres.append(type(exc).__name__)
    print(path.stem, chiffres)
