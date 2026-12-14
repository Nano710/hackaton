"""API et tâches de fond de la Chronique de confiance."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from psycopg_pool import AsyncConnectionPool
from urllib3 import PoolManager, Timeout
from .config import BUCKET, NODES, MINIO_HOSTS, Settings, metrics, _init_label_sets
from . import ingest, storage, access, hklib

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=0.65) as conn:
            await asyncio.wait_for(conn.execute("SELECT 1"), timeout=0.2)
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=0.65)
        if not ok:
            app.state.recovery.add(node)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        app.state.recovery.add(node)
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=12, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password, secure=False,
                    region='us-east-1',http_client=PoolManager(maxsize=16,retries=False,timeout=Timeout(connect=0.5,read=2)))
        for node in NODES
    }
    if hklib.key_fingerprint(settings.generator_public_key_b64)!=settings.generator_key_fingerprint:
        raise RuntimeError('Empreinte du générateur incohérente')
    for secret in (settings.jury_token,settings.approval_a,settings.approval_b,settings.hmac_key,settings.master_key):
        if not secret or secret.startswith('change-me'):
            raise RuntimeError('Configurer les secrets locaux')
    if settings.approval_a == settings.approval_b:
        raise RuntimeError("Les approbations doivent etre distinctes")
    st = app.state
    # Trois copieurs de 12 objets, le controle et les sondes partagent ce pool.
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(48))
    # Limiter les transactions concurrentes pour laisser des connexions aux sondes,
    # aux refus, aux trois copieurs et au controle des archives.
    st.ingestions = asyncio.Semaphore(4)
    st.key = hklib.load_public_key(settings.generator_public_key_b64)
    st.recovery = set(NODES)
    st.signals = {n:asyncio.Event() for n in NODES}
    st.lag = dict.fromkeys(NODES,0)
    # batch_id -> [corps, manifeste, noeuds restants], borne a 1 000 lots (environ 200 Mio).
    st.cache = {}
    st.rotate,st.last_check,st.summary = 0,None,{}
    st.verify_lock = asyncio.Lock()
    _init_label_sets()
    # Les refus sont durables. Raccorder le compteur au journal apres un redemarrage.
    async with st.db.connection() as conn:
        async for cause, total in await conn.execute("SELECT cause,count(*) FROM rejections GROUP BY cause"):
            metrics.rejections.labels(cause).inc(total)
    # Creer la serie a zero avant le premier incident, comme les autres compteurs.
    metrics.http_requests.labels('/ingest/batch','POST','500')
    metrics.audit_entries.labels('forensic_search','allowed')
    watchers = [asyncio.create_task(storage_watch(app)), asyncio.create_task(db_watch(app))]
    watchers.extend(asyncio.create_task(storage.replicate(st,n)) for n in NODES)
    watchers.append(asyncio.create_task(storage.monitor(st)))
    yield
    for watcher in watchers:
        watcher.cancel()
    await asyncio.gather(*watchers,return_exceptions=True)
    await app.state.db.close()


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)


@app.get("/health")
async def health(request: Request):
    hot, *nodes = await asyncio.gather(check_hot(request.app),
                                       *(check_minio(request.app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "dependencies": dependencies}
    return JSONResponse(body, status_code=503 if status == "unhealthy" else 200)


@app.get("/metrics")
async def prometheus_metrics():
    ingest.update_window()
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


app.include_router(ingest.router)
app.include_router(storage.router)
app.include_router(access.router)
