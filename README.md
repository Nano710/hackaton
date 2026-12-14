# Équipe nano — Chronique de confiance

> Ce dossier a été créé à partir du socle de l'organisation. Remplacez chaque « TODO » avant la remise :
> `preflight-submission.py --stage final` refuse un dossier qui en contient encore.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

TODO : autres commandes nécessaires (aucune intervention manuelle ne doit être requise au démarrage).

## Notre architecture

TODO : 5 à 10 lignes. Ce qui se passe entre la réception d'un lot et son archivage ; les services ajoutés ; les tâches de fond.

## Partie 2 — Recevoir les lots sans se faire tromper

`POST /ingest/batch` applique 7 contrôles dans l'ordre du sujet et s'arrête au premier échec : structure (`422`), preuve de travail (`429`), hash (`422`), empreinte de clé (`403`), signature (`403`), fraîcheur ±120 s (`422`), rejeu (`409`). Accepté : `202`, puis appel de `store_accepted_batch` (point d'entrée de la partie 3).

- **Où** : la logique est dans `api/app/ingest.py`, sans base ni MinIO, donc testable seule. `api/app/main.py` branche la route, les métriques et la table `rejections`.
- **Ordre et coût** : la preuve de travail passe en 2ᵉ car elle ne coûte qu'un SHA-256. Une inondation de faux lots est donc arrêtée avant la canonicalisation de 500 événements et la vérification ECDSA.
- **Difficulté** : décidée par le serveur, jamais par le client. Elle vaut 6 bits jusqu'à 20 000 événements reçus dans la dernière seconde (fenêtre glissante, lot courant compris) et 8 au-delà. Une tâche de fond la republie toutes les 250 ms, pour qu'elle redescende à 6 même sans trafic.
- **Rejeu** : les `batch_id` acceptés restent 10 min en mémoire, ce qui bloque aussi deux copies arrivées en même temps. La base est aussi consultée : la table `custody`, dont la contrainte `UNIQUE` sur `batch_id` sert de garde durable. Au-delà de 10 min, un rejeu est de toute façon trop vieux pour le contrôle de fraîcheur.
- **Refus** : aucune écriture dans `events`, `custody` ni MinIO. Une seule ligne est écrite dans `rejections` : date, `batch_id`, cause, code, et l'expéditeur pseudonymisé `HMAC(HK_HMAC_KEY, source_module|IP)`. Ces lignes sont écrites par paquets toutes les 200 ms, pour tenir une inondation.
- **Métriques** : `hk_logs_received_total`, `hk_logs_accepted_total`, `hk_batches_total{result}`, `hk_ingestion_seconds`, `hk_pow_validations_total{result}`, `hk_pow_difficulty`, `hk_rejections_total{cause}`, `hk_pow_window_events`.
- **Tests** : `python -m pytest api/tests -q`. Il y a un test par contrôle, plus les 8 lots de `KIT/sample-corpus/` comparés à `manifest.json`. Pour l'API en marche : `python outils/envoyer_corpus.py`.

**Radar des attaques** (Grafana, dossier « HK 2026 ») : un tableau de bord de travail qui montre le taux d'acceptation, les refus par cause en temps réel et sur la période, la fenêtre et la difficulté de la preuve de travail, le temps d'ingestion p50/p95/p99, et les expéditeurs les plus refusés (pseudonymisés, lus dans `rejections`). Il ne change ni les codes de réponse ni l'ordre des contrôles.

## Nos choix de vie privée

TODO : quels champs gardés, lesquels supprimés et pourquoi ; comment les secrets sont détectés ; comment fonctionne le chiffrement par sujet ; la limite d'export choisie.

## Nos choix techniques

TODO : 2 ou 3 choix argumentés (avec une mesure si possible) et les alternatives écartées.

## Limites connues

TODO : ce qui ne marche pas ou pas encore, ce qui pourrait casser sous charge.

## Outils d'assistance et licences

**Assistants de programmation (IA).** L'équipe a utilisé **Claude Code** (Anthropic) et **Codex** (OpenAI). Claude Code a écrit la partie 2 (`api/app/ingest.py`, la route dans `main.py`), ses tests (`api/tests/test_ingest.py`), le tableau de bord « Radar des attaques » et `outils/envoyer_corpus.py`. Chaque ligne a été relue par l'équipe, qui en reste responsable.

**Bibliothèques.** Aucune bibliothèque ajoutée à l'image : la partie 2 utilise `pydantic` (MIT, déjà présent dans `vendor/wheels/` comme dépendance de FastAPI) et `cryptography` (Apache-2.0 / BSD) via `hklib`. Pour les tests, `pytest` (MIT) est installé sur le poste de développement seulement, pas dans l'image.
