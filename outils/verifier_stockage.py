#!/usr/bin/env python3
"""Preuve de la partie 3 : regarde DIRECTEMENT dans la base et les 3 MinIO, comme le jury.

    python outils/verifier_stockage.py [--kit "../Phase 1 HK_2026/KIT"]

À lancer après outils/envoyer_corpus.py. Sur le poste, le script se copie dans le conteneur de
l'API (seul endroit d'où l'on joint la base et MinIO, qui ne sont pas exposés) avec le corpus,
s'y exécute, puis fouille aussi `docker compose logs`. Il ne modifie rien ; la seule écriture
tentée est la suppression d'une version WORM dans N2/N3, qui DOIT être refusée.

Pour chaque lot accepté du corpus (01, 02, 03, 05), il vérifie :
  - base : 1 maillon custody, autant de lignes events que d'événements ;
  - sceau : racine Merkle et maillon de garde recalculés avec hklib à partir du lot d'origine ;
  - MinIO : archive + manifeste présents dans N1, N2, N3, SHA-256 égal à celui de custody,
    rétention COMPLIANCE dans N2/N3, copie faite moins de 5 s après l'acceptation ;
  - vie privée : aucune IP, subject_id, actor ni secret du lot d'origine en clair, nulle part.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ACCEPTED = ("01-normal-batch.json", "02-mixed-security-batch.json", "03-secret-leak-batch.json", "05-replay-first.json")
SECRET_VALUE = re.compile(r"HKDEV-[A-Za-z0-9-]+")
CONTAINER_DIR = "/tmp/hkcheck"


def sensitive_values(envelope: dict) -> set[str]:
    """Ce qui ne doit JAMAIS apparaître en clair : identifiants personnels et secrets du lot."""
    values = set()
    for event in envelope["logs"]:
        for name in ("src_ip", "dst_ip", "subject_id", "actor"):
            if len(event[name]) >= 4:
                values.add(event[name])
        values.update(SECRET_VALUE.findall(event["free_text"]))
    return values


# --------------------------------------------------------------------------------------
# Côté conteneur
# --------------------------------------------------------------------------------------

def in_container(corpus: Path) -> int:
    sys.path.insert(0, "/srv")
    import psycopg
    from minio import Minio
    from app import hklib

    db = psycopg.connect(f"host=hot dbname={os.environ['HK_DB_NAME']} user={os.environ['HK_DB_USER']} "
                         f"password={os.environ['HK_DB_PASSWORD']}")
    hosts = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
    minio = {n: Minio(h, os.environ["HK_MINIO_ROOT_USER"], os.environ["HK_MINIO_ROOT_PASSWORD"], secure=False)
             for n, h in hosts.items()}
    failures: list[str] = []

    def check(ok: bool, message: str) -> None:
        if not ok:
            failures.append(message)

    print(f"{'lot':<30} {'events':>6} {'custody':>7} {'merkle':>6} {'garde':>5}  "
          f"{'N1':>3} {'N2':>3} {'N3':>3} {'sha256':>6} {'WORM':>4} {'délai':>6}  clair")
    for name in ACCEPTED:
        envelope = json.loads((corpus / name).read_text(encoding="utf-8"))
        batch_id = envelope["batch_id"]
        row = db.execute("SELECT seq, event_count, merkle_root, previous_hash, current_hash, created_at, storage, "
                         "received_at FROM custody WHERE batch_id = %s", (batch_id,)).fetchall()
        check(len(row) == 1, f"{name}: {len(row)} maillon(s) custody")
        if not row:
            continue
        seq, event_count, merkle_root, previous, current, created_at, storage, received_at = row[0]
        n_events = db.execute("SELECT count(*) FROM events WHERE batch_id = %s", (batch_id,)).fetchone()[0]
        check(n_events == event_count == len(envelope["logs"]), f"{name}: {n_events} events / {event_count}")

        # Sceau recalculé à la main, à partir du lot d'ORIGINE (created_at = celui enregistré).
        root = hklib.merkle_root(hklib.merkle_leaves(envelope["logs"]))
        link = hklib.custody_hash(previous, batch_id, envelope["payload_hash"], root, created_at,
                                  envelope["source_module"], envelope["pow_nonce"], envelope["pow_difficulty"])
        check(root == merkle_root, f"{name}: racine Merkle différente")
        check(link == current, f"{name}: maillon de garde différent")

        # Les trois MinIO.
        present, sha_ok, worm_ok, delays, blobs = {}, True, True, [], []
        for node, client in minio.items():
            try:
                data = client.get_object("logs", storage["object_key"]).read()
                manifest = client.get_object("logs", storage["manifest_key"]).read()
                stat = client.stat_object("logs", storage["object_key"])
                present[node] = True
                blobs += [data, manifest]
                sha_ok &= hashlib.sha256(data).hexdigest() == storage["object_sha256"]
                sha_ok &= json.loads(manifest)["object_sha256"] == storage["object_sha256"]
                delays.append((stat.last_modified - received_at).total_seconds())
                if node != "n1":
                    retention = client.get_object_retention("logs", storage["object_key"])
                    worm_ok &= retention is not None and retention.mode == "COMPLIANCE"
                    try:  # tentative de suppression de la version : DOIT échouer
                        client.remove_object("logs", storage["object_key"], version_id=stat.version_id)
                        worm_ok = False
                        failures.append(f"{name}: suppression ACCEPTÉE dans {node} !")
                    except Exception:  # noqa: BLE001 - refus attendu
                        pass
            except Exception as exc:  # noqa: BLE001
                present[node] = False
                failures.append(f"{name}: {node} illisible ({type(exc).__name__})")
        check(sha_ok, f"{name}: SHA-256 différent de custody")
        # MinIO date les objets à la seconde près : un écart négatif veut dire « dans la même seconde ».
        max_delay = max(0.0, max(delays, default=99.0))
        check(max_delay < 5, f"{name}: copie après {max_delay:.1f} s")

        # Vie privée : rien en clair dans la base (events + custody) ni dans les objets.
        db_text = " ".join(str(r) for r in db.execute(
            "SELECT e::text FROM events e WHERE batch_id = %s", (batch_id,)).fetchall())
        db_text += str(storage)
        haystack = db_text + " ".join(blob.decode("utf-8", "replace") for blob in blobs)
        leaks = sorted(v for v in sensitive_values(envelope) if v in haystack)
        check(not leaks, f"{name}: en clair -> {leaks}")

        mark = lambda ok: "oui" if ok else "NON"  # noqa: E731
        print(f"{name:<30} {n_events:>6} {seq:>7} {mark(root == merkle_root):>6} {mark(link == current):>5}  "
              f"{mark(present.get('n1')):>3} {mark(present.get('n2')):>3} {mark(present.get('n3')):>3} "
              f"{mark(sha_ok):>6} {mark(worm_ok):>4} {max_delay:>5.2f}s  {'aucune' if not leaks else 'FUITE'}")

    # Chaîne complète : chaque maillon pointe sur le précédent, aucune branche.
    links = db.execute("SELECT previous_hash, current_hash FROM custody ORDER BY seq").fetchall()
    chain_ok = all(links[i][0] == (links[i - 1][1] if i else hklib.GENESIS_HASH) for i in range(len(links)))
    check(chain_ok, "chaîne de garde rompue")
    print(f"\nchaîne de garde : {len(links)} maillon(s), {'intacte' if chain_ok else 'ROMPUE'}")
    refused = db.execute("SELECT count(*) FROM rejections").fetchone()[0]
    keys = db.execute("SELECT count(*), count(*) FILTER (WHERE wrapped_key IS NULL) FROM subject_keys").fetchone()
    print(f"clés de sujets  : {keys[0]} (détruites : {keys[1]}) ; lignes rejections : {refused}")
    # Les lots refusés n'ont rien laissé : ni custody, ni events, ni objet.
    for name in ("04-invalid-signature-batch.json", "07-insufficient-pow-batch.json", "08-clock-skew-future.json"):
        batch_id = json.loads((corpus / name).read_text(encoding="utf-8"))["batch_id"]
        traces = db.execute("SELECT (SELECT count(*) FROM custody WHERE batch_id = %s) + "
                            "(SELECT count(*) FROM events WHERE batch_id = %s)", (batch_id, batch_id)).fetchone()[0]
        objects = sum(1 for c in minio.values() for _ in c.list_objects("logs", prefix=f"batches/{batch_id}"))
        check(traces == 0 and objects == 0, f"{name}: refusé mais {traces} ligne(s), {objects} objet(s)")
        print(f"refusé {name:<32}: {traces} ligne custody/events, {objects} objet MinIO")
    print("\n" + ("PASS" if not failures else "FAIL\n - " + "\n - ".join(failures)))
    return 0 if not failures else 1


# --------------------------------------------------------------------------------------
# Côté poste : copie dans le conteneur, exécution, puis fouille des journaux
# --------------------------------------------------------------------------------------

def on_host(kit: Path) -> int:
    team = Path(__file__).resolve().parents[1]
    corpus = kit / "sample-corpus"

    def compose(*args: str, **kwargs) -> subprocess.CompletedProcess:
        return subprocess.run(["docker", "compose", *args], cwd=team, text=True, encoding="utf-8",
                              errors="replace", **kwargs)

    compose("exec", "-T", "api", "rm", "-rf", CONTAINER_DIR, capture_output=True)
    compose("cp", str(corpus), f"api:{CONTAINER_DIR}", check=True, capture_output=True)
    compose("cp", str(Path(__file__).resolve()), f"api:{CONTAINER_DIR}/verifier_stockage.py", check=True,
            capture_output=True)
    result = compose("exec", "-T", "-e", "HK_IN_CONTAINER=1", "api", "python",
                     f"{CONTAINER_DIR}/verifier_stockage.py", CONTAINER_DIR)
    compose("exec", "-T", "api", "rm", "-rf", CONTAINER_DIR, capture_output=True)

    logs = compose("logs", "--no-log-prefix", capture_output=True).stdout
    values = set()
    for name in ACCEPTED:
        values |= sensitive_values(json.loads((corpus / name).read_text(encoding="utf-8")))
    leaks = sorted(v for v in values if v in logs)
    print(f"journaux docker compose : {len(logs.splitlines())} lignes, "
          f"{'aucune donnée personnelle ni secret en clair' if not leaks else 'EN CLAIR : ' + str(leaks)}")
    return result.returncode or (1 if leaks else 0)


def main() -> int:
    if os.environ.get("HK_IN_CONTAINER"):
        return in_container(Path(sys.argv[1]))
    team = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kit", type=Path, default=team.parent / "Phase 1 HK_2026" / "KIT")
    return on_host(parser.parse_args().kit)


if __name__ == "__main__":
    sys.exit(main())
