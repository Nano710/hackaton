"""Démarre l'équipe AMAN avec Compose et conserve les secrets entre deux lancements."""
from pathlib import Path
import os,secrets,subprocess,sys
os.chdir(Path(__file__).resolve().parent)
env = Path('.env')
if not env.exists():
    lines = []
    for line in Path('.env.example').read_text(encoding='utf8').splitlines():
        key,sep,value = line.partition('=')
        if sep and value.startswith('change-me'):
            line = key+'='+secrets.token_hex(24)
        lines.append(line)
    with env.open('x',encoding='utf8') as stream:
        stream.write('\n'.join(lines)+'\n')
    if os.name!='nt':
        env.chmod(0o600)
if len(list(Path('vendor/wheels').glob('*.whl')))<26:
    sys.exit('Extraction incomplète. Extraire le ZIP avec python -m zipfile -e dans un dossier court.')
subprocess.run(['docker','compose','build','--pull=false','api'],check=True)
# Certaines versions de Compose conservent une ancienne image si le tag local est reutilise.
def identifiant(*args):
    return subprocess.check_output(['docker', *args], text=True).strip()


def actualiser():
    cible = identifiant('image', 'inspect', '-f', '{{.Id}}', 'hk2026-aman/api:local')
    for service in ('storage-init', 'api'):
        conteneur = identifiant('compose', 'ps', '-aq', service)
        if conteneur and identifiant('inspect', '-f', '{{.Image}}', conteneur) != cible:
            subprocess.run(['docker', 'compose', 'up', '-d', '--no-build', '--pull', 'never',
                            '--no-deps', '--force-recreate', service], check=True)
            if service == 'storage-init':
                if identifiant('wait', identifiant('compose', 'ps', '-aq', service)) != '0':
                    sys.exit("Echec de l'initialisation des stockages")


subprocess.run(['docker','compose','up','-d','--pull','never','--no-build'],check=True)
actualiser()
subprocess.run(['docker','compose','ps','-a'],check=True)
print('Suivi : http://localhost:19300    API : http://localhost:19443/docs')
