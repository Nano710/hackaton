# AMAN • Chronique de confiance

Prototype d’équipe pour la phase 1 de HK 2026, Dataverse 5.0. Utiliser uniquement des données synthétiques. Le code s’appuie sur le socle de l’organisation. ChatGPT, Codex et Claude (Anthropic, via Claude Code) ont assisté à la conception, à l’écriture du code, aux tests, aux mesures et à la documentation. Claude a mesuré et intégré la réécriture de la requête de détection des secrets, mis à jour PREUVES.md et contrôlé l’archive de remise. L’équipe doit relire et maîtriser chaque partie.

## Démarrer sur le poste de développement

Placer le dossier HK2026_aman à côté de « Phase 1 HK_2026 ». Les neuf images du kit doivent être présentes. Arrêter l'ancien projet avec docker compose stop dans son dossier pour libérer les ports. Ne pas effacer ses volumes. Depuis HK2026_aman, dans PowerShell, lancer chaque commande après réussite de la précédente.

```powershell
python demarrer.py
python verifier.py
python -B tests/officiel.py
```

Le lanceur crée une seule fois un fichier .env contenant des secrets aléatoires pour le développement. Garder le même fichier avec ses volumes et ne jamais le partager. Les variables HK_* de l'organisation sont prioritaires. Le script verifier.py envoie les exemples publics du kit avec des identifiants de lots et des dates renouvelés, sans modifier les logs signés. Il ajoute des traces de test persistantes et ne demande aucune clé privée. Vérifier les refus puis la preuve et les copies. Ouvrir http://localhost:19443/health, http://localhost:19443/docs et http://localhost:19300. Swagger affiche les routes. Les corps et en-têtes lus par Request ne sont pas tous décrits par Swagger.

Pour le démarrage du jury sur une base neuve, Compose doit recevoir les variables du kit. Les trois migrations sont nécessaires. Le service storage-init doit sortir avec le code 0.

```powershell
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps -a
```

Après modification de Python, relancer `python demarrer.py`. Le lanceur compare les identifiants des images de l’API et de l’initialisation avec la dernière construction. Pour arrêter, exécuter docker compose stop. Pour tester sur base neuve, créer un projet distinct et un nouveau fichier .env, puis arrêter l'ancien projet pour éviter les conflits de ports. Les migrations ne s’appliquent automatiquement que lors de la création des volumes.

## Répartition et décisions à savoir expliquer

1. Entrée, validation.py et ingest.py. Vérification stricte du schéma et des 500 événements maximum. PoW 6 ou 8 bits dans une fenêtre glissante sur un seul processus. Calcul d'une seule représentation canonique par événement, puis vérification ECDSA P-256 sur le condensat précalculé. Contrôle de fraîcheur strictement inférieur à 120 secondes. Verrou par lot, puis verrou bref sur la tête de garde. Refus enregistrés sans les logs.
2. Protection, privacy.py et migrations. Le texte libre est supprimé intégralement. On ne conserve que les catégories de secrets, comptées une fois par famille et par événement. Les actions sont limitées à une liste ou ramenées à la classe d'événement. Les adresses, acteurs et sujets sont pseudonymisés dans la base. Les archives chiffrent ces quatre champs avec AES-GCM par personne. Le lot, la position et la feuille authentifient le contexte. Les clés individuelles sont enveloppées avec une clé dérivée par SHA-256 du secret maître à forte entropie. Aucun cache persistant de clé déchiffrée. Les métadonnées du générateur doivent rester techniques et sans données personnelles.
3. Résilience, storage.py. COPY en bloc et ajout atomique dans custody et outbox. Le 202 est envoyé après validation de la transaction PostgreSQL. Trois tâches indépendantes recopient les octets attendus et suppriment la file après le dernier accusé. Les deux copies froides incluent un manifeste. Chaque écriture transmet le SHA-256 attendu (x-amz-checksum-sha256) : MinIO refuse l'objet si les octets reçus diffèrent (XAmzContentChecksumMismatch, vérifié sur N1, N2 et N3). Les copies de reprise après panne ou échec sont en plus relues et comparées au SHA-256 attendu. Après le COMMIT, l'API garde le corps et le manifeste du lot en mémoire (1 000 lots au plus) : les trois copieurs ne relisent la base qu'après un redémarrage ou si ce cache est plein. La migration 004 compresse la file outbox en LZ4. Le vérificateur verrouille les maillons dans l'ordre des batch_id, comme les copieurs, pour éviter les interblocages. Les nouvelles versions N1 sont comparées à la référence SHA-256 en base. Pour plus de 96 lots, contrôle des 48 derniers, d'une tranche tournante et des objets manquants ou dont l'ETag a changé. L'ETag sert à prioriser. Un POST /integrity/verify avec jeton vérifie tout. Nouvelle version depuis N2, ou N3 en secours, après vérification.
4. Enquêtes, access.py et audit.py. Recherche exacte par q sur identifiant de log, de lot, pseudonyme IP, hash de feuille, de lot, de racine, de maillon ou d'archive. Une preuve par page dans la fenêtre Hot. Page 1 à 100, quota de 50 consultations par minute par dossier ou IP. Le rôle investigator, un dossier et un motif de 20 à 300 caractères sont requis. La double approbation révèle seulement les quatre champs chiffrés. L'effacement exige en plus le jeton jury. Le reçu contient date, pseudonyme, empreinte de la clé enveloppée et maillon d'audit. Le journal est filtrable par action, result et case_id. Le hash d'audit couvre le hash précédent concaténé au JSON canonique de [date UTC ISO, action, rôle, dossier pseudonymisé, motif pseudonymisé, résultat, détails].

## Essais locaux reproductibles

Depuis HK2026_aman avec les valeurs DEV et Docker Desktop. Les tests écrivent des logs synthétiques persistants. Le générateur et le validateur sont lus sans modification. Le poste de développement ne requiert ni cryptography ni pytest sous Windows.

```powershell
$env:PYTHONUTF8 = '1'
python -B verifier.py
python -B tests/officiel.py
$kit = (Resolve-Path '../Phase 1 HK_2026/KIT').Path
$client = @('run','--rm','--pull','never','--network','hk2026-aman_data','-v',"${kit}:/kit:ro",'-v',"${PWD}/tests:/tests:ro")
docker @client --env-file .env hk2026-aman/api:local python -B /tests/integration.py
python -B tests/panne.py
docker @client hk2026-aman/api:local python -B -u /tests/charge.py 1500/5 7500/6 15000/10 15000/60 50000/3
python -B tests/fenetre.py
python -B tests/tableaux.py
Get-Content -Raw -Encoding UTF8 tests/bilan.py | docker compose exec -T api python -
```

- `tests/officiel.py` exécute les fichiers officiels du kit voisin. Si le validateur ou les vecteurs manquent, il lit le ZIP Phase 1 HK_2026.zip placé à côté du dossier d’équipe ou le chemin ZIP passé en argument. Il vérifie les fichiers communs, extrait les ressources de test dans un répertoire temporaire sous tmp et produit tmp/validation.json. Les cinq fonctions de test de api/tests tournent dans l'image locale, réseau désactivé.
- `tests/integration.py` utilise les accès DEV du conteneur de test pour vérifier la base et les trois stockages. Il tente de supprimer une version WORM dédiée, altère une nouvelle version N1 du lot témoin et efface uniquement un sujet synthétique aléatoire. Ne pas exécuter sur des données de production. `tests/panne.py` arrête uniquement cold-n2 du projet hk2026-aman, puis demande son redémarrage dans un bloc finally.
- `tests/charge.py` appelle run_load du générateur officiel pour les paliers normaux. Le dernier palier envoie 300 lots signés dont 240 à nonce invalide. Les graines changent pour éviter tout rejeu. L'horloge du lot commence avant la préparation du corpus. Une préparation longue réduit la fenêtre de fraîcheur. Les durées du générateur excluent la préparation. Les sondes du client suivent aussi cette préparation. Le client de charge externe consomme des ressources sur le même poste. Tout reste local.
- `tests/fenetre.py` attend une fenêtre vide au démarrage du test. Les 60 lots ont une PoW invalide et une structure de 500 événements dérivée de la fixture 07. Le script mesure la difficulté dans /metrics puis vérifie le retour à 6 bits après 1,1 s de repos.
- `tests/bilan.py` compare les totaux Hot, les maillons et les copies, vérifie les marqueurs DEV et recalcule les deux chaînes dans un instantané SQL en lecture seule. Au-delà de 24 h, la rétention peut expliquer un écart entre Hot et le cumul de garde.
- `tests/tableaux.py` lit via Grafana les requêtes des 42 cases simples sur 30 minutes. Une absence de valeur apparaît comme None, notamment quand un quantile est indéfini hors charge. Les tableaux du jury restent ceux du kit.

## Ressources, exploitation et sécurité

Les plafonds Compose totalisent 4 vCPU et 6 080 Mio, initialisation comprise. L'API dispose de 1,2 vCPU, TimescaleDB de 1,05, chaque MinIO de 0,35 et Prometheus de 0,15. Sous charge, MinIO limité à 0,25 vCPU était bridé dans 64 % des périodes CFS, alors que TimescaleDB consommait environ 0,63 vCPU. Le pool accepte 12 connexions. Quatre transactions d'ingestion valides au maximum laissent de la place aux contrôles, à la réplication et aux requêtes de santé. Le pipeline PostgreSQL conserve deux lectures distinctes pour le verrou de rejeu et la recherche du lot. L'insertion du maillon et la mise en file forment une seule instruction SQL. Les trois copieurs traitent et confirment les lots par paquets de douze, avec un pool de 48 threads. Les clés déchiffrées et les pseudonymes en mémoire sont limités au lot. La forme canonique signée, le JSON chiffré et les pseudonymes HMAC réutilisent un encodeur et une clé HMAC préparés une fois : `tests/test_equivalence.py` vérifie sur 2 000 cas qu'ils produisent exactement les mêmes octets que hklib. Les nonces AES-GCM d'un lot sont tirés en un seul appel `os.urandom(12 × n)` : 500 appels système par lot rendaient le GIL aux threads de copie et bloquaient la boucle d'ingestion. Le marqueur [MASQUE:token] évite que le détecteur SQL confonde une catégorie de masquage avec une affectation de secret. La requête hk_db_secret_scan de monitoring/exporters/postgres-queries.yaml applique la même expression régulière au même échantillon de 20 000 lignes, mais une seule fois par texte distinct, puis additionne les occurrences. Les noms et colonnes des métriques sont inchangés.

La migration 003 retire les index sur action et event_type, inutilisés par les recherches, et indexe les quotas par client. La migration 004 passe la file outbox en LZ4. Pour un ancien volume AMAN ayant déjà reçu 001 et 002, exécuter une fois avec la base en marche, hors charge.

```powershell
docker compose exec -T hot sh -c 'psql -v ON_ERROR_STOP=1 -U $POSTGRES_USER -d $POSTGRES_DB -f /docker-entrypoint-initdb.d/003_index.sql'
docker compose exec -T hot sh -c 'psql -v ON_ERROR_STOP=1 -U $POSTGRES_USER -d $POSTGRES_DB -f /docker-entrypoint-initdb.d/004_outbox_lz4.sql'
```

Grafana est public en lecture selon le protocole. Son accès SQL passe par aman_lecture, limité aux colonnes des tableaux de bord. Le mot de passe SQL est dérivé du secret administrateur Grafana avec un préfixe distinct. Conserver des secrets aléatoires forts et deux approbations différentes. Ne jamais publier .env, le contenu des en-têtes ou la configuration Compose résolue. L'API coupe les journaux d'URL pour protéger les identifiants et n'utilise que des gabarits de route dans les métriques.

Les mesures de temps CPU dans PREUVES concernent le processus API uniquement. Elles ne donnent ni consommation électrique ni bilan carbone. Les seules dépendances sont celles du kit. Voir IMAGE_LICENSES.txt pour les images et les notices embarquées dans vendor/wheels pour les dépendances, dont FastAPI (MIT), Uvicorn (BSD-3-Clause), psycopg et psycopg-pool (LGPL), minio et prometheus-client (Apache-2.0), cryptography (Apache-2.0 ou BSD-3-Clause).

## Limites connues

Consulter PREUVES.md pour les débits mesurés et les objectifs manqués. La fenêtre PoW dépend d'un processus unique. Le moteur de recherche ne couvre que la rétention Hot de 24 h et recalcule les chaînes à chaque consultation. Le vérificateur parcourt l'inventaire et les chaînes, ce qui augmente avec la durée d'exploitation. Un arrêt entre le PUT et la confirmation SQL peut créer une version supplémentaire. Object Lock protège les versions existantes, une nouvelle version peut être ajoutée. Les archives conservent un pseudonyme corrélable. La destruction de la clé concerne la base active, sans garantie de purge physique du WAL ni des sauvegardes. Les en-têtes de rôle suivent le concours. Une identité authentifiée serait indispensable hors concours. Le champ source_module doit rester un identifiant technique, car il entre dans le calcul de garde. Le mode hors ligne intégral sur machine neuve et les secrets du jury restent à tester.
