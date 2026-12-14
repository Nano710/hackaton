"""API HK 2026 : point de départ fourni par l'organisation.

Ce qui MARCHE déjà :
  - lecture des variables d'environnement du jury (classe Settings) ;
  - connexion à TimescaleDB (pool asynchrone `app.state.db`) ;
  - connexion aux trois MinIO (`app.state.minio["n1" | "n2" | "n3"]`, bucket `logs` déjà créé) ;
  - déclaration des 14 métriques obligatoires et des métriques de tableau de bord (module `metrics`) ;
  - GET /health et GET /metrics ;
  - mise à jour de hk_storage_healthy toutes les 5 s ;
  - métriques alimentées automatiquement : requêtes HTTP par route et code (hk_http_*),
    hk_build_info, et toutes les 10 s depuis la base : hk_custody_chain_length,
    hk_privacy_subjects, hk_integrity_incidents_open.

Ce qui reste à coder par l'équipe : toutes les routes qui répondent 501 (voir SUJET.md, partie
indiquée dans chaque route) et l'alimentation des métriques marquées « À ALIMENTER ».
Vous pouvez réorganiser ce fichier comme vous voulez, sans renommer les métriques.
Les calculs communs (signature, PoW, Merkle, chaîne de garde, pseudonyme) sont dans `app/hklib.py`.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg_pool import AsyncConnectionPool

from . import hklib, ingest, replication, storage

log = logging.getLogger("hk2026")

BUCKET = "logs"
NODES = ("n1", "n2", "n3")


# --- configuration (noms imposés par le jury) -----------------------------------

@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10")))


MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


# --- les 14 métriques obligatoires (noms exacts, ne pas renommer) ----------------

class metrics:  # noqa: N801 - simple espace de noms
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- métriques de tableau de bord (contracts/metrics-dashboard.txt) ---------------
    # Alimentées par le socle :
    http_requests = Counter("hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Durée des requêtes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    # À ALIMENTER par l'équipe :
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds", "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")


def _init_label_sets() -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    # Tableau de bord : les compteurs démarrent à 0. hk_chain_valid n'est PAS initialisé :
    # tant que l'équipe ne le calcule pas, Grafana affiche « pas de mesure » plutôt qu'un faux 1.
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


# --- dépendances --------------------------------------------------------------

async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=2) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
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


# --- partie 2 : preuves minimales des refus, fenêtre PoW --------------------------

class RejectionLog:
    """Écrit les lignes `rejections` par paquets, hors du chemin de la requête.

    Sous une inondation (épreuve B), un INSERT par lot refusé coûterait une connexion et un
    aller-retour à chaque fois : on regroupe toutes les 200 ms (ou tous les 500 refus).
    Une ligne ne contient que : date, batch_id, expéditeur pseudonymisé, cause, code. Jamais le lot.
    """

    FLUSH_INTERVAL_S = 0.2
    FLUSH_SIZE = 500
    MAX_PENDING = 100_000  # si la base est indisponible longtemps, on garde les plus récents
    SQL = "INSERT INTO rejections (at, batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s, %s)"

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self.pool = pool
        self.pending: deque[tuple] = deque(maxlen=self.MAX_PENDING)
        self.wakeup = asyncio.Event()

    def add(self, batch_id: str | None, sender_pseudo: str, cause: str, http_code: int) -> None:
        self.pending.append((datetime.now(timezone.utc), batch_id, sender_pseudo, cause, http_code))
        if len(self.pending) >= self.FLUSH_SIZE:
            self.wakeup.set()

    async def flush(self) -> None:
        while self.pending:
            rows = [self.pending.popleft() for _ in range(min(len(self.pending), 1000))]
            try:
                async with self.pool.connection(timeout=2) as conn:
                    async with conn.cursor() as cur:
                        await cur.executemany(self.SQL, rows)
            except Exception as exc:  # noqa: BLE001 - base indisponible : on réessaiera
                self.pending.extendleft(reversed(rows))
                log.warning("rejections : écriture différée (%s)", type(exc).__name__)
                return

    async def run(self) -> None:
        while True:
            try:
                await asyncio.wait_for(self.wakeup.wait(), timeout=self.FLUSH_INTERVAL_S)
            except asyncio.TimeoutError:
                pass
            self.wakeup.clear()
            await self.flush()


def publish_pow_window(checker: ingest.Checker) -> None:
    now = time.monotonic()
    metrics.pow_window_events.set(checker.window.events(now))
    metrics.pow_difficulty.set(checker.window.required_bits(now))


async def replication_watch(app: FastAPI) -> None:
    """Toutes les secondes : copies en attente et retard par nœud (tableau de bord F)."""
    while True:
        replicator: replication.Replicator = app.state.replicator
        for node in NODES:
            metrics.replication_pending.labels(node=node).set(replicator.pending(node))
            metrics.replication_lag.labels(node=node).set(replicator.lag(node))
        await asyncio.sleep(1)


async def replication_recover(app: FastAPI) -> None:
    """Au démarrage : remet en file les copies manquantes (la base peut mettre un peu à répondre)."""
    for _ in range(60):
        try:
            count = await app.state.replicator.recover()
            if count:
                log.warning("réplication : %d lot(s) à rattraper", count)
            return
        except Exception:  # noqa: BLE001
            await asyncio.sleep(2)


async def pow_window_watch(app: FastAPI) -> None:
    """Fait redescendre la fenêtre (et la difficulté à 6) même quand plus aucun lot n'arrive."""
    last_prune = time.monotonic()
    while True:
        publish_pow_window(app.state.checker)
        if time.monotonic() - last_prune > 30:
            app.state.checker.replay_guard.prune(time.monotonic())
            last_prune = time.monotonic()
        await asyncio.sleep(0.25)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = AsyncConnectionPool(settings.db_dsn, min_size=2, max_size=10, open=False)
    await app.state.db.open(wait=False)
    app.state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user, secret_key=settings.minio_password, secure=False)
        for node in NODES
    }
    _init_label_sets()
    app.state.checker = ingest.Checker(settings.generator_key_fingerprint)
    app.state.rejection_log = RejectionLog(app.state.db)
    # Partie 3 : stockage tout-ou-rien (storage.py) et copies N1/N2/N3 (replication.py).
    app.state.objects = replication.ObjectStore(settings.minio_user, settings.minio_password)
    app.state.store = storage.BatchStore(
        storage.PgDatabase(app.state.db), app.state.objects, storage.KeyRing(settings.master_key),
        settings.hmac_key, settings.generator_key_fingerprint)
    app.state.replicator = replication.Replicator(
        app.state.objects, app.state.db,
        on_write=lambda node, ok: metrics.replication_writes.labels(node=node, result="ok" if ok else "failed").inc())
    app.state.replicator.start()
    watchers = [asyncio.create_task(storage_watch(app)), asyncio.create_task(db_watch(app)),
                asyncio.create_task(app.state.rejection_log.run()), asyncio.create_task(pow_window_watch(app)),
                asyncio.create_task(replication_watch(app)), asyncio.create_task(replication_recover(app))]
    # À vous : démarrer ici vos autres tâches de fond (vérificateur d'intégrité...).
    yield
    for watcher in watchers:
        watcher.cancel()
    await app.state.replicator.stop()
    await app.state.rejection_log.flush()  # les derniers refus ne sont pas perdus à l'arrêt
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
    hot = await check_hot(request.app)
    nodes = await asyncio.gather(*(check_minio(request.app, node) for node in NODES))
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
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


def todo(part: str) -> JSONResponse:
    return JSONResponse({"detail": f"non codé ({part} de SUJET.md)"}, status_code=501)


# --- partie 2 : POST /ingest/batch ---------------------------------------------

async def store_accepted_batch(app: FastAPI, verdict: ingest.Verdict) -> storage.StoredBatch:
    """Partie 3 : un lot qui a passé les 7 contrôles est nettoyé, chiffré, rangé et scellé.

    1. storage.BatchStore.store : clés des sujets + archive N1 + events + custody, en une seule
       transaction (tout ou rien). Exception -> la route répond 503 et rien n'est resté écrit.
       storage.AlreadyStored -> rejeu détecté par la base (contrainte UNIQUE) -> 409.
    2. Une fois la transaction validée : copies N2, N3 et manifestes, en arrière-plan
       (replication.Replicator), avec nouvelles tentatives si un nœud est en panne.
    """
    stored = await app.state.store.store(verdict.envelope, verdict.batch_id, verdict.required_bits)
    for kind, count in stored.redactions.items():
        metrics.secret_redactions.labels(kind=kind).inc(count)
    n1_ok = stored.n1_version_id is not None
    metrics.replication_writes.labels(node="n1", result="ok" if n1_ok else "failed").inc()
    pending = {"n1": {"manifest"} if n1_ok else {"object", "manifest"},
               "n2": {"object", "manifest"}, "n3": {"object", "manifest"}}
    app.state.replicator.submit(replication.Job(
        stored.batch_id, stored.object_key, storage.manifest_key(stored.batch_id), stored.object_sha256,
        stored.archive, stored.manifest, pending))
    return stored


async def batch_in_custody(app: FastAPI, batch_id: str) -> bool:
    """Rejeu, vérification durable : ce batch_id a-t-il déjà un maillon de garde ?"""
    async with app.state.db.connection(timeout=2) as conn:
        cur = await conn.execute("SELECT 1 FROM custody WHERE batch_id = %s", (batch_id,))
        return await cur.fetchone() is not None


async def read_body_capped(request: Request, limit: int) -> bytes | None:
    """Lit le corps, ou None s'il dépasse `limit` octets (lecture coupée, mémoire protégée)."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    app_ = request.app
    settings: Settings = app_.state.settings
    checker: ingest.Checker = app_.state.checker
    body = await read_body_capped(request, ingest.MAX_BODY_BYTES)
    started = time.perf_counter()  # « réception complète du lot »

    try:
        verdict = await checker.check(
            body, now=ingest.utc_now(), already_accepted=lambda batch_id: batch_in_custody(app_, batch_id))
    except Exception as exc:  # noqa: BLE001 - base injoignable pendant le contrôle de rejeu
        log.warning("ingestion : contrôle impossible (%s)", type(exc).__name__)
        return JSONResponse({"status": "error", "detail": "service momentanément indisponible"}, status_code=503)

    metrics.logs_received.inc(verdict.event_count)
    publish_pow_window(checker)
    if verdict.pow_valid is not None:
        metrics.pow_validations.labels(result="accepted" if verdict.pow_valid else "rejected").inc()

    def reject(v: ingest.Verdict) -> JSONResponse:
        # Aucune écriture dans events, custody ni MinIO : une seule ligne de preuve minimale.
        ip = request.client.host if request.client else ""
        sender = hklib.pseudonym(settings.hmac_key, f"{v.source_module}|{ip}")
        app_.state.rejection_log.add(v.batch_id, sender, v.cause, v.http_code)
        metrics.batches.labels(result="rejected").inc()
        metrics.rejections.labels(cause=v.cause).inc()
        return JSONResponse({"status": "rejected", "cause": v.cause, "detail": v.detail}, status_code=v.http_code)

    if not verdict.accepted:
        return reject(verdict)

    try:
        await store_accepted_batch(app_, verdict)
    except storage.AlreadyStored:
        # Rejeu vu par la base seulement (ex. API redémarrée) : même réponse qu'au contrôle 7.
        verdict.accepted, verdict.http_code, verdict.cause, verdict.detail = False, 409, "replay", "lot déjà reçu"
        return reject(verdict)
    except Exception as exc:  # noqa: BLE001
        checker.replay_guard.release(verdict.batch_id)
        log.error("ingestion : stockage du lot %s impossible (%s)", verdict.batch_id, type(exc).__name__)
        return JSONResponse({"status": "error", "detail": "stockage indisponible, renvoyez le lot"}, status_code=503)

    metrics.logs_accepted.inc(verdict.event_count)
    metrics.batches.labels(result="accepted").inc()
    metrics.ingestion_seconds.observe(time.perf_counter() - started)
    return JSONResponse({"status": "accepted", "batch_id": verdict.batch_id, "events": verdict.event_count,
                         "pow_difficulty": verdict.required_bits}, status_code=202)


@app.get("/storage/status")
async def storage_status(request: Request):
    """Partie 3 : état réel de N1, N2, N3 (KIT/contracts/storage-status.schema.json)."""
    app_ = request.app
    try:
        body = await replication.storage_status(app_.state.objects, app_.state.db, app_.state.replicator,
                                                app_.state.settings.worm_retention_days)
    except Exception as exc:  # noqa: BLE001 - base injoignable
        log.warning("storage/status : %s", type(exc).__name__)
        return JSONResponse({"detail": "état indisponible"}, status_code=503)
    return JSONResponse(body)


@app.get("/integrity/status")
async def integrity_status():
    return todo("partie 4")


@app.post("/integrity/verify")
async def integrity_verify():
    return todo("partie 4")


@app.get("/forensics/search")
async def forensics_search():
    return todo("partie 5")


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str):
    return todo("partie 5")


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str):
    return todo("partie 5")


@app.get("/audit/access")
async def audit_access():
    return todo("partie 5")
