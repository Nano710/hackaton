#!/usr/bin/env python3
"""Envoie les 8 lots de KIT/sample-corpus à l'API en marche et compare à manifest.json.

    python outils/envoyer_corpus.py [--url http://localhost:19443] [--kit "../Phase 1 HK_2026/KIT"]

Les lots du kit sont datés (2026-01-15T10:00:00Z) ; le manifeste précise « clock check disabled
or fixture time accepted ». Plutôt que de désactiver le contrôle de fraîcheur dans l'API, on
décale `created_at` de chaque lot de (maintenant - date des lots), en gardant l'écart d'origine :
le lot 08, daté de 2036, reste donc 10 ans dans le futur et doit être refusé.
Ce décalage ne change ni la signature (elle porte sur `logs`), ni le payload_hash, ni la preuve de
travail (challenge:payload_hash:nonce) : les 7 contrôles voient le même lot, en plus frais.

Le lot 05 n'est accepté qu'UNE fois : relancer le script dans les 10 minutes donne 409 sur 05,
c'est le contrôle de rejeu qui fonctionne. Bibliothèque standard uniquement.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

FIXTURE_TIME = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)


def refreshed(envelope: dict, now: datetime) -> dict:
    created = datetime.fromisoformat(envelope["created_at"].replace("Z", "+00:00"))
    shifted = created + (now - FIXTURE_TIME)
    envelope["created_at"] = shifted.isoformat(timespec="seconds").replace("+00:00", "Z")
    return envelope


def post(url: str, envelope: dict) -> tuple[int, str]:
    request = urllib.request.Request(url, data=json.dumps(envelope).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def main() -> int:
    team = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default="http://localhost:19443")
    parser.add_argument("--kit", type=Path, default=team.parent / "Phase 1 HK_2026" / "KIT")
    args = parser.parse_args()
    corpus = args.kit / "sample-corpus"
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))

    now = datetime.now(timezone.utc)
    rows, failures = [], 0
    for case in manifest["cases"]:
        envelope = refreshed(json.loads((corpus / case["file"]).read_text(encoding="utf-8")), now)
        expected = case.get("expected_http", 202)
        code, body = post(f"{args.url}/ingest/batch", envelope)
        try:
            cause = json.loads(body).get("cause") or json.loads(body).get("status", "")
        except ValueError:
            cause = body[:40]
        ok = code == expected
        failures += not ok
        rows.append((case["file"], str(expected), str(code), cause, "OK" if ok else "ÉCART"))

    headers = ("lot", "attendu", "obtenu", "cause", "")
    widths = [max(len(r[i]) for r in [headers, *rows]) for i in range(len(headers))]
    for row in [headers, tuple("-" * w for w in widths), *rows]:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)))
    print(f"\n{len(rows) - failures}/{len(rows)} conformes")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
