"""A lancer depuis le poste, dans HK2026_aman. N2 est relance meme en cas d'erreur."""
import sys
import time
import subprocess
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verifier import call, lot

compose = ['docker', 'compose', '-p', 'hk2026-aman']
assert subprocess.check_output(compose+['ps','-q','cold-n2']).strip()
b = lot()
try:
    start = time.monotonic()
    subprocess.run(compose+['stop','cold-n2'], check=True)
    call('/ingest/batch',202,b)
    assert call('/health')['dependencies']['n2']['status']=='unhealthy'
    from urllib.request import urlopen
    import json
    from verifier import env
    url = 'http://127.0.0.1:'+env['HK_GRAFANA_PORT']+'/api/datasources/proxy/uid/hk-prometheus/api/v1/query?query=hk_storage_healthy'
    while time.monotonic()-start<30:
        series = json.load(urlopen(url,timeout=3))['data']['result']
        if any(s['metric']['node']=='n2' and float(s['value'][1])==0 for s in series):
            print('N2 indisponible via Grafana (s)',round(time.monotonic()-start,3))
            break
        time.sleep(1)
    else:
        raise TimeoutError('Sonde N2')
finally:
    start = time.monotonic()
    subprocess.run(compose+['start','cold-n2'], check=True)
headers={'X-HK-Role':'investigator','X-HK-Case-ID':b['batch_id'],
         'X-HK-Reason':'Controle local de la reprise N2'}
while time.monotonic()-start<120:
    if 'n2' in call('/forensics/search?q='+b['batch_id'],headers=headers)['custody']['storage_nodes']:
        print('Rattrapage (s)',round(time.monotonic()-start,3))
        break
    time.sleep(3)
else:
    raise TimeoutError('Rattrapage N2')
