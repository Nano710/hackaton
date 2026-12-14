"""Partie 3 (suite) : copier chaque archive dans N1, N2 et N3, et le dire dans custody.

Pourquoi en arrière-plan ? N2 et N3 sont verrouillés WORM : un objet écrit ne peut plus être
effacé, pas même par root. On ne les écrit donc qu'APRÈS la validation de la transaction (voir
storage.py) : un lot annulé n'y laisse jamais rien. Et si N2 tombe (épreuve F), l'ingestion
continue sans erreur : les copies attendent et repartent dès son retour.

Chaque lot devient une « tâche » : écrire l'archive et le manifeste sur chaque nœud qui ne les a
pas encore. Une tâche ratée est retentée (1 s, 2 s, puis toutes les 5 s). Chaque écriture
réussie est inscrite dans custody.storage (clé, version, empreinte), relue par la partie 4.

Mémoire : l'archive reste en mémoire tant qu'un nœud l'attend. Si ça dépasse MEMORY_BUDGET (par
exemple N2 arrêté longtemps sous charge), on la libère dès que N1 l'a, et on la relira depuis N1
en vérifiant son SHA-256 contre custody.

Au démarrage, `recover()` relit custody : tout lot dont une copie manque est remis en file.
"""

from __future__ import annotations

import asyncio
import io
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

import urllib3
from minio import Minio

from . import hklib

log = logging.getLogger("hk2026.replication")

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


class ObjectStore:
    """Accès aux trois MinIO, sans bloquer la boucle asyncio.

    Clients dédiés : délais courts et AUCUNE nouvelle tentative interne (sinon un nœud arrêté
    ferait patienter chaque appel plusieurs secondes). Les nouvelles tentatives, c'est nous qui
    les décidons. Pool de fils dédié : un nœud lent n'affame pas le reste de l'API.
    """

    def __init__(self, access_key: str, secret_key: str, timeout_s: float = 3.0) -> None:
        http = urllib3.PoolManager(
            timeout=urllib3.Timeout(connect=1.0, read=timeout_s), retries=urllib3.Retry(total=0), maxsize=16)
        self.clients = {node: Minio(MINIO_HOSTS[node], access_key=access_key, secret_key=secret_key,
                                    secure=False, http_client=http) for node in NODES}
        self.pool = ThreadPoolExecutor(max_workers=24, thread_name_prefix="minio")
        self.timeout_s = timeout_s + 1.5

    async def _call(self, fn: Callable[[], Any]) -> Any:
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(loop.run_in_executor(self.pool, fn), timeout=self.timeout_s)

    async def put(self, node: str, key: str, data: bytes) -> str | None:
        """Écrit un objet ; renvoie son version_id (N1 versionné, N2/N3 Object Lock = versionnés)."""
        result = await self._call(lambda: self.clients[node].put_object(
            BUCKET, key, io.BytesIO(data), len(data), content_type="application/json"))
        return result.version_id

    async def get(self, node: str, key: str) -> bytes:
        def read() -> bytes:
            response = self.clients[node].get_object(BUCKET, key)
            try:
                return response.read()
            finally:
                response.close()
                response.release_conn()
        return await self._call(read)

    async def remove(self, node: str, key: str, version_id: str | None) -> None:
        await self._call(lambda: self.clients[node].remove_object(BUCKET, key, version_id=version_id))

    async def healthy(self, node: str) -> bool:
        try:
            return bool(await self._call(lambda: self.clients[node].bucket_exists(BUCKET)))
        except Exception:  # noqa: BLE001
            return False


@dataclass
class Job:
    batch_id: str
    object_key: str
    manifest_key: str
    sha256: str                                   # empreinte attendue de l'archive (vient de custody)
    data: bytes | None                            # archive en mémoire (None : à relire depuis un nœud)
    manifest: bytes | None
    pending: dict[str, set[str]]                  # nœud -> {"object", "manifest"} restant à écrire
    created: float = field(default_factory=time.monotonic)
    attempts: int = 0


class Replicator:
    WORKERS = 4
    MEMORY_BUDGET = 192 * 1024 * 1024
    FLUSH_INTERVAL_S = 0.3

    def __init__(self, objects: ObjectStore, pool, on_write: Callable[[str, bool], None]) -> None:
        self.objects = objects
        self.pool = pool                           # pool psycopg (mise à jour de custody.storage)
        self.on_write = on_write                   # métrique hk_replication_writes_total{node, result}
        self.jobs: dict[str, Job] = {}
        self.queue: asyncio.Queue[str] = asyncio.Queue()
        self.memory = 0
        self.updates: list[tuple[str, str, dict[str, Any]]] = []
        self.last_sync: dict[str, datetime | None] = {node: None for node in NODES}
        self.tasks: list[asyncio.Task] = []

    # --- file de tâches -------------------------------------------------------------

    def submit(self, job: Job) -> None:
        if job.batch_id in self.jobs:
            return
        self.jobs[job.batch_id] = job
        if job.data is not None:
            self.memory += len(job.data)
        self.queue.put_nowait(job.batch_id)

    def start(self) -> None:
        self.tasks = [asyncio.create_task(self._worker()) for _ in range(self.WORKERS)]
        self.tasks.append(asyncio.create_task(self._flusher()))

    async def stop(self) -> None:
        for task in self.tasks:
            task.cancel()
        await self._flush()

    def pending(self, node: str) -> int:
        return sum(1 for job in self.jobs.values() if job.pending.get(node))

    def lag(self, node: str) -> float:
        """Âge de la plus vieille copie en attente pour ce nœud (0 si à jour)."""
        now = time.monotonic()
        ages = [now - job.created for job in self.jobs.values() if job.pending.get(node)]
        return max(ages, default=0.0)

    # --- travail ----------------------------------------------------------------------

    async def _worker(self) -> None:
        while True:
            batch_id = await self.queue.get()
            job = self.jobs.get(batch_id)
            if job is None:
                continue
            try:
                await self._process(job)
            except Exception as exc:  # noqa: BLE001 - une tâche ne doit jamais tuer le travailleur
                log.warning("réplication %s : %s", batch_id, type(exc).__name__)
            if any(job.pending.values()):
                job.attempts += 1
                delay = min(5.0, float(job.attempts))
                asyncio.get_running_loop().call_later(delay, self.queue.put_nowait, batch_id)
            else:
                self._finish(job)

    async def _source(self, job: Job, part: str) -> bytes | None:
        """Relit l'archive (ou le manifeste) depuis un nœud qui l'a déjà ; vérifie l'archive."""
        key = job.object_key if part == "object" else job.manifest_key
        for node in NODES:
            if part in job.pending.get(node, set()):
                continue
            try:
                data = await self.objects.get(node, key)
            except Exception:  # noqa: BLE001
                continue
            if part == "manifest" or hklib.sha256_hex(data) == job.sha256:
                return data
        return None

    async def _process(self, job: Job) -> None:
        needs = set().union(*job.pending.values())
        if "object" in needs and job.data is None:
            job.data = await self._source(job, "object")
            if job.data is not None:
                self.memory += len(job.data)
        if "manifest" in needs and job.manifest is None:
            job.manifest = await self._source(job, "manifest")
        await asyncio.gather(*(self._write_node(job, node) for node in NODES if job.pending.get(node)))
        # Mémoire : si N1 a l'archive, on peut la relire plus tard au lieu de la garder.
        if (job.data is not None and self.memory > self.MEMORY_BUDGET
                and "object" not in job.pending.get("n1", set()) and any(job.pending.values())):
            self.memory -= len(job.data)
            job.data = None

    async def _write_node(self, job: Job, node: str) -> None:
        for part in ("object", "manifest"):  # l'archive d'abord, puis son manifeste
            if part not in job.pending[node]:
                continue
            data = job.data if part == "object" else job.manifest
            if data is None:
                return  # source introuvable pour l'instant : on réessaiera
            key = job.object_key if part == "object" else job.manifest_key
            try:
                version_id = await self.objects.put(node, key, data)
            except Exception:  # noqa: BLE001 - nœud indisponible
                self.on_write(node, False)
                return
            self.on_write(node, True)
            job.pending[node].discard(part)
            self.last_sync[node] = datetime.now(timezone.utc)
            info = ({"key": key, "version_id": version_id, "sha256": job.sha256} if part == "object"
                    else {"manifest_key": key, "manifest_version_id": version_id})
            self.updates.append((job.batch_id, node, info))

    def _finish(self, job: Job) -> None:
        self.jobs.pop(job.batch_id, None)
        if job.data is not None:
            self.memory -= len(job.data)

    # --- custody.storage ----------------------------------------------------------------

    async def _flusher(self) -> None:
        while True:
            await asyncio.sleep(self.FLUSH_INTERVAL_S)
            await self._flush()

    async def _flush(self) -> None:
        if not self.updates:
            return
        updates, self.updates = self.updates, []
        from psycopg.types.json import Jsonb
        try:
            async with self.pool.connection(timeout=5) as conn:
                async with conn.cursor() as cur:
                    await cur.executemany(
                        "UPDATE custody SET storage = storage || jsonb_build_object(%s::text, "
                        "coalesce(storage -> %s, '{}'::jsonb) || %s) WHERE batch_id = %s",
                        [(node, node, Jsonb(info), batch_id) for batch_id, node, info in updates])
        except Exception as exc:  # noqa: BLE001 - base indisponible : on garde pour la prochaine fois
            self.updates = updates + self.updates
            log.warning("custody.storage : mise à jour différée (%s)", type(exc).__name__)

    # --- rattrapage au démarrage ------------------------------------------------------------

    async def recover(self, limit: int = 20_000) -> int:
        """Remet en file chaque lot dont une copie (archive ou manifeste) manque sur un nœud."""
        missing_any = " OR ".join(
            f"NOT coalesce(storage -> '{node}' ? 'version_id', false) "
            f"OR NOT coalesce(storage -> '{node}' ? 'manifest_version_id', false)" for node in NODES)
        async with self.pool.connection(timeout=10) as conn:
            cur = await conn.execute(
                f"SELECT batch_id::text, storage FROM custody WHERE storage ? 'object_sha256' AND ({missing_any}) "
                "ORDER BY seq LIMIT %s", (limit,))
            rows = await cur.fetchall()
        for batch_id, storage in rows:
            pending = {}
            for node in NODES:
                info = storage.get(node) or {}
                parts = {part for part, field_name in (("object", "version_id"), ("manifest", "manifest_version_id"))
                         if field_name not in info}
                if parts:
                    pending[node] = parts
            self.submit(Job(batch_id, storage["object_key"], storage["manifest_key"], storage["object_sha256"],
                            None, None, pending))
        return len(rows)


async def storage_status(objects: ObjectStore, pool, replicator: Replicator, worm_days: int) -> dict[str, Any]:
    """GET /storage/status (KIT/contracts/storage-status.schema.json).

    Disponibilité : interrogée en direct. Nombres et tailles : lus dans custody.storage (lister
    des centaines de milliers d'objets à chaque appel serait trop lent) ; chaque lot = 2 objets
    (archive + manifeste).
    """
    healthy = await asyncio.gather(*(objects.healthy(node) for node in NODES))
    counts = {}
    async with pool.connection(timeout=3) as conn:
        for node in NODES:
            cur = await conn.execute(
                "SELECT count(*) FILTER (WHERE storage -> %s ? 'version_id'), "
                "count(*) FILTER (WHERE storage -> %s ? 'manifest_version_id'), "
                "coalesce(sum((storage ->> 'object_size')::bigint) FILTER (WHERE storage -> %s ? 'version_id'), 0) "
                "FROM custody", (node, node, node))
            counts[node] = await cur.fetchone()
    now = datetime.now(timezone.utc)
    until = (now.timestamp() + worm_days * 86400)
    nodes = {}
    for node, ok in zip(NODES, healthy):
        archives, manifests, size = counts[node]
        last = replicator.last_sync[node]
        worm = node in ("n2", "n3")
        nodes[node] = {
            "healthy": ok,
            "object_count": int(archives + manifests),
            "version_count": int(archives + manifests),
            "size_bytes": int(size),
            "replication_lag_seconds": round(replicator.lag(node), 3),
            "last_sync_at": last.isoformat().replace("+00:00", "Z") if last else None,
            "object_lock_mode": "COMPLIANCE" if worm else None,
            "retention_until": (datetime.fromtimestamp(until, timezone.utc).isoformat().replace("+00:00", "Z")
                                if worm else None),
        }
    return {"timestamp": now.isoformat().replace("+00:00", "Z"), "nodes": nodes}
