"""Prépare les trois MinIO au démarrage (service `storage-init`, lancé une fois).

- N1 (warm-n1) : bucket `logs` avec versioning ;
- N2 et N3 (cold-n2, cold-n3) : bucket `logs` avec Object Lock, mode COMPLIANCE,
  rétention par défaut de HK_WORM_RETENTION_DAYS jours.

Idempotent : relancé sur des volumes existants, il ne change rien.
Fourni par l'organisation ; vous n'avez normalement pas à le modifier.
"""

from __future__ import annotations

import hashlib
import psycopg
from psycopg import sql
import os
import sys
import time

from minio import Minio
from minio.commonconfig import COMPLIANCE, ENABLED
from minio.objectlockconfig import DAYS, ObjectLockConfig
from minio.versioningconfig import VersioningConfig

BUCKET = "logs"
HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}


def client(host: str) -> Minio:
    return Minio(host, access_key=os.environ["HK_MINIO_ROOT_USER"], secret_key=os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)


def wait_ready(minio: Minio, name: str, timeout_s: int = 180) -> None:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            minio.list_buckets()
            return
        except Exception as exc:  # noqa: BLE001
            if time.monotonic() > deadline:
                raise SystemExit(f"{name}: MinIO injoignable ({exc})")
            time.sleep(1)


def configure_lecture():
    """Limiter Grafana aux seules colonnes des tableaux de bord publics."""
    password = hashlib.sha256(
        ("aman-grafana:" + os.environ["HK_GRAFANA_ADMIN_PASSWORD"]).encode()
    ).hexdigest()
    with psycopg.connect(host="hot", dbname=os.environ["HK_DB_NAME"],
                         user=os.environ["HK_DB_USER"], password=os.environ["HK_DB_PASSWORD"]) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='aman_lecture'").fetchone():
            conn.execute("CREATE ROLE aman_lecture LOGIN CONNECTION LIMIT 8")
        # Seul le verificateur SCRAM passe dans la requete SQL.
        verifier = conn.pgconn.encrypt_password(password.encode(), b"aman_lecture", b"scram-sha-256")
        conn.execute(sql.SQL("ALTER ROLE aman_lecture PASSWORD {}").format(sql.Literal(verifier.decode())))
        conn.execute("ALTER ROLE aman_lecture SET statement_timeout='3s'")
        conn.execute("GRANT USAGE ON SCHEMA public TO aman_lecture")
        conn.execute("GRANT SELECT ON rejections, integrity_incidents TO aman_lecture")
        conn.execute("""GRANT SELECT(seq,batch_id,source_module,received_at,event_count,merkle_root,
                     previous_hash,current_hash,key_fingerprint,integrity_status) ON custody TO aman_lecture""")
        conn.execute("""GRANT SELECT(seq,at,action,role,case_id,reason,result,previous_hash,current_hash)
                     ON audit_log TO aman_lecture""")


def main() -> int:
    configure_lecture()
    days = int(os.environ.get("HK_WORM_RETENTION_DAYS", "365"))
    for node, host in HOSTS.items():
        minio = client(host)
        wait_ready(minio, node)
        worm = node in ("n2", "n3")
        if not minio.bucket_exists(BUCKET):
            minio.make_bucket(BUCKET, object_lock=worm)
        if worm:
            config = minio.get_object_lock_config(BUCKET)
            if config.mode != COMPLIANCE or (config.duration or (0, None))[0] < days:
                minio.set_object_lock_config(BUCKET, ObjectLockConfig(COMPLIANCE, days, DAYS))
            config = minio.get_object_lock_config(BUCKET)
            print(f"{node}: bucket {BUCKET} Object Lock {config.mode} {config.duration}")
        else:
            minio.set_bucket_versioning(BUCKET, VersioningConfig(ENABLED))
            print(f"{node}: bucket {BUCKET} versioning {minio.get_bucket_versioning(BUCKET).status}")
    print("stockages prêts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
