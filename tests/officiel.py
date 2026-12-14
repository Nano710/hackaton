"""Executer les outils officiels, sans ecrire dans le kit ni conserver sa copie."""
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
kit = root.parent / 'Phase 1 HK_2026' / 'KIT'
archive = Path(sys.argv[1]) if len(sys.argv)>1 else root.parent/'Phase 1 HK_2026.zip'
tmp = root/'tmp'
tmp.mkdir(exist_ok=True)
assert tmp.resolve().parent == root
with tempfile.TemporaryDirectory(dir=tmp) as dossier:
    if not (kit/'validator-public/validate.py').exists() or not (kit/'test-vectors').is_dir():
        with zipfile.ZipFile(archive) as z:
            copie = Path(dossier)/'KIT'
            for name in z.namelist():
                rel = name.removeprefix('Phase 1 HK_2026/KIT/')
                if name.endswith('/') or not rel.startswith(('contracts/','test-vectors/','sample-corpus/','validator-public/validate.py')):
                    continue
                cible = copie/rel
                assert cible.resolve().is_relative_to(copie)
                data = z.read(name)
                if (kit/rel).is_file():
                    assert (kit/rel).read_bytes()==data
                cible.parent.mkdir(exist_ok=True,parents=True)
                cible.write_bytes(data)
            kit = copie
    # Les vecteurs utilisent cryptography fourni dans l'image, sans installation Windows.
    docker = ['docker','run','--rm','--network','none','--pull','never',
              '-v',str(kit)+':/kit:ro','-v',str(root/'api/tests')+':/tests:ro',
              '-e','HK_KIT_VECTORS=/kit/test-vectors','hk2026-aman/api:local','python','-B']
    subprocess.run(docker+['/kit/validator-public/validate.py','--self-test'],check=True)
    subprocess.run(docker+['-c',"""import sys
sys.path.insert(0,'/tests')
import test_hklib as tests
for name,func in vars(tests).items():
    if name.startswith('test_'):
        func()
        print('OK',name)
"""],check=True)
    port = next(x.split('=',1)[1] for x in (root/'.env').read_text().splitlines() if x.startswith('HK_PUBLIC_PORT='))
    subprocess.run([sys.executable,'-B',str(kit/'validator-public/validate.py'),'--submission',str(root),
                    '--base-url','http://127.0.0.1:'+port,'--report',str(tmp/'validation.json')],check=True)
