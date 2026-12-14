"""Test DEV Windows/Linux. Aucun paquet Python à installer sur le poste."""
import json,uuid,urllib.request,urllib.error,sys,time
from pathlib import Path
from datetime import datetime,timezone,timedelta
from copy import deepcopy

ROOT = Path(__file__).resolve().parent
KIT = next(ROOT.parent.glob('*/KIT/sample-corpus'), None)
env = dict(line.split('=',1) for line in (ROOT/'.env').read_text(encoding='utf8').splitlines()
           if line.startswith('HK_') and '=' in line)
BASE = 'http://127.0.0.1:'+env['HK_PUBLIC_PORT']
def call(path,code=200,data=None,headers=None):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(BASE+path,body,{'Content-Type':'application/json',**(headers or {})})
    try:
        res = urllib.request.urlopen(req,timeout=12)
    except urllib.error.HTTPError as err:
        res=err
    raw = res.read()
    if res.status!=code:
        raise RuntimeError(f'{path.split("?")[0]} : HTTP {res.status}, attendu {code}')
    print(f'OK {res.status}  {path.split("?")[0]}')
    return json.loads(raw)

def lot(name='01'):
    b=json.loads(next(KIT.glob(name+'-*.json')).read_bytes())
    # L'enveloppe peut être actualisée sans modifier le tableau signé.
    b['created_at']=datetime.now(timezone.utc).isoformat()
    b['batch_id']=str(uuid.uuid4())
    return b

def run():
    if not KIT:
        sys.exit('Placer ce dossier à côté du dossier contenant KIT.')
    for i in range(60):
        try:
            if call('/health')['status']=='healthy':
                break
        except (OSError,RuntimeError):
            pass
        time.sleep(2)
    else:
        sys.exit('Vérifier docker compose ps -a et docker compose logs --tail 30 api')
    url='/ingest/batch'
    b=lot('05')
    call(url,202,b)
    copie=lot('06')
    copie.update(batch_id=b['batch_id'],created_at=b['created_at'])
    assert copie==b
    call(url,409,copie)
    for case,code,cause in [('04',403,'signature'),('07',429,'pow')]:
        r=call(url,code,lot(case))
        assert r['cause']==cause,r
    b=lot('08')
    b['created_at']=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat()
    assert call(url,422,b)['cause']=='clock'
    b=lot()
    b['logs'][0]['status']=599
    assert call(url,422,b)['cause']=='hash'
    b=lot('07')
    b['unexpected']=1
    assert call(url,422,b)['cause']=='structure'
    for name in ['01','02','03']:
        b=lot(name)
        call(url,202,b)
    headers={'X-HK-Role':'investigator','X-HK-Case-ID':'DEV-'+uuid.uuid4().hex,
             'X-HK-Reason':'Controle local des preuves de test'}
    approvals={f'X-HK-Approval-{x}':env['HK_APPROVAL_'+x] for x in 'AB'}
    path='/forensics/search?q='+b['batch_id']
    # Relire le journal pour chaque refus, sans imprimer le motif ni le dossier.
    for nom,cause in [('X-HK-Role','role'),('X-HK-Case-ID','case'),('X-HK-Reason','reason')]:
        incomplets = {k:v for k,v in headers.items() if k!=nom}
        avant = call('/audit/access?action=forensic_denied&limit=1', headers=headers)['entries']
        assert call(path,403,headers=incomplets)['detail']==cause
        apres = call('/audit/access?action=forensic_denied&limit=1', headers=headers)['entries'][0]
        assert apres['details']['cause']==cause and apres['result']=='denied'
        assert not avant or apres['seq']>avant[0]['seq']
    masked=call(path,headers=headers)
    assert masked['merkle_proof']['valid'] and not masked['log']['decrypted']
    call(path,403,headers={**headers,'X-HK-Approval-A':env['HK_APPROVAL_A']})
    call(path+'&limit=101',429,headers=headers)
    visible=call(path,headers={**headers,**approvals})
    if visible['custody']['integrity_status']!='erased':
        assert visible['log']['decrypted']
        dossier=headers['X-HK-Case-ID']
        audit=call('/audit/access?action=decrypt&case_id='+dossier, headers=headers)
        assert audit['entries'][0]['result']=='allowed'
    assert 'HKDEV-' not in json.dumps(visible)
    for _ in range(20):
        if len(call(path,headers=headers)['custody']['storage_nodes'])==3:
            break
        time.sleep(.25)
    else:
        sys.exit('Réplication incomplète après 5 s. Vérifier /storage/status.')
    print('Stockages :',call('/storage/status')['nodes'])
    print('Intégrité :',call('/integrity/status'))
    print('PASS : réception, rejets, rejeu, accès, preuve et réplication.')
if __name__=='__main__':
    run()
