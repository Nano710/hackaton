"""Produire une copie chronometree jetable sans toucher aux sources de l'API."""
from pathlib import Path
import shutil

app = Path('tmp/profil')
shutil.copytree('api/app',app,dirs_exist_ok=True)
(app/'chrono.py').write_text("""
from time import perf_counter as now
from functools import wraps
import inspect
import os

def mesure(nom, debut):
    os.write(1, f'MESURE {nom} {(now()-debut)*1000:.4f}\\n'.encode())

def minuter(nom):
    def decorer(fn):
        @wraps(fn)
        def direct(*args,**kw):
            debut=now()
            try:
                return fn(*args,**kw)
            finally:
                mesure(nom,debut)
        @wraps(fn)
        async def asynchrone(*args,**kw):
            debut=now()
            try:
                return await fn(*args,**kw)
            finally:
                mesure(nom,debut)
        return asynchrone if inspect.iscoroutinefunction(fn) else direct
    return decorer
""",encoding='utf8')


def modifier(module, lignes, fonctions=()):
    chemin=app/(module+'.py')
    texte=chemin.read_text(encoding='utf8')
    for ancien, nouveau in lignes:
        assert ancien in texte, ancien
        texte=texte.replace(ancien,nouveau,1)
    for nom in fonctions:
        debut=('async ' if 'async def '+nom+'(' in texte else '')+'def '+nom+'('
        assert debut in texte
        texte=texte.replace(debut, '@minuter("'+nom+'")\n'+debut,1)
    chemin.write_text('from .chrono import minuter, mesure, now as top\n'+texte, encoding='utf8')


modifier('ingest',[
    ('    async with conn.pipeline():','    t=top()\n    async with conn.pipeline():'),
    ('    secret = state.',"    mesure('rejeu_sql',t)\n    t=top()\n    secret = state."),
    ('    keys = await',"    mesure('hmac_sujets',t)\n    keys = await"),
    ('    root, digest =',"    t=top()\n    root, digest ="),
    ('    async with conn.cursor()', "    mesure('merkle_manifeste',t)\n    t=top()\n    async with conn.cursor()"),
    ('            await copy.write(rows)',"            await copy.write(rows)\n    mesure('copy',t)\n    t=top()"),
    ('    parent = prev', "    mesure('verrou_tete_sql',t)\n    t=top()\n    parent = prev"),
    ('    return stats', "    mesure('garde_file',t)\n    return stats"),
    ('    async with state.ingestions, state.db.connection() as conn:\n        stored = await store(conn,state,b,leaves)',"""    t=top()
    async with state.ingestions:
        mesure('semaphore',t)
        t=top()
        async with state.db.connection() as conn:
            mesure('pool',t)
            stored = await store(conn,state,b,leaves)
            t=top()
        mesure('commit_retour',t)
    mesure('serveur',start)""")])
modifier('validation',[
    ('    if not hklib.pow_ok', '    debut=top()\n    if not hklib.pow_ok'),
    ('    if abs(((now or',"""    mesure('crypto',debut)
    now = now or datetime.now(timezone.utc)
    age = (now-date(b['created_at'])).total_seconds()
    __import__('os').write(1, f'AGE {age:.6f}\\n'.encode())
    if abs(((now or""")],['structure','parse','check'])
modifier('privacy',[],['load_keys','encode'])
modifier('storage',[
    ('    meta = write(client,node,path,body)','    debut=top()\n    meta = write(client,node,path,body)'),
    ('    return meta',"""    mesure('copie_'+node,debut)
    retard=float(age)*1000+(top()-debut)*1000
    __import__('os').write(1, f'MESURE retard_{node} {retard:.4f}\\n'.encode())
    return meta""")],['read','write','verify','backlog'])
modifier('audit',[],['chains'])
modifier('main',[
    ('                cur = await conn.execute(', '                debut=top()\n                cur = await conn.execute('),
    ('            metrics.custody_chain_length.set','            mesure("monitor_sql",debut)\n            metrics.custody_chain_length.set')],['check_hot','check_minio'])
