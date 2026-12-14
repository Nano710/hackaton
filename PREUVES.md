# Preuves — équipe aman

Essais locaux du 14 décembre 2026. Les essais de fin de journée portent sur la copie extraite de l'archive finale, dans un projet Compose distinct aux volumes neufs. Les commandes exactes figurent dans README.md. Une case vide indique un échec ou une preuve partielle. Utilisation de ChatGPT, de Codex et de Claude (Claude Code) pour le code, le diagnostic, les tests, les mesures et la rédaction.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - tests/officiel.py, live_health HTTP 200 healthy. verifier.py confirme les quatre dépendances.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - GET anonyme /api/search et /api/dashboards/home sur le port 19300.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  - /api/dashboards/home donne Synthèse du jury. /api/search liste aussi War Room et les épreuves A, B, C, D, F et G.
- [x] les tests de `api/tests` passent
  - tests/officiel.py, 5 fonctions exécutées sur les vecteurs du ZIP officiel dans l’image Docker.
- [x] un lot du générateur arrive sur `/ingest/batch`
  - tests/integration.py utilise generate_batch du kit et POST /ingest/batch.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - Générateur officiel en mode load, 15 lots de 500 acceptés sur 15 au premier palier.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - verifier.py a obtenu 403 (04), 409 (copie de 05 identique à 06), 429 (07) et 422 (08 daté à +5 min). Horodatages et UUID de test renouvelés.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - tests/integration.py cumule défauts de structure, PoW, hash et horloge. Le contrôle prioritaire donne 422 structure, puis 429 pow, puis 422 hash quand les défauts précédents sont levés.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - tests/integration.py signe avec une seconde clé éphémère P-256. HTTP 403, cause key avant clock.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - verifier.py, HTTP 202 puis 409, décalage de +5 min refusé en 422. tests/integration.py, 16 requêtes concurrentes, un 202 et quinze 409.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  - tests/integration.py sur la copie extraite de l'archive finale (code identique), projet Compose distinct : « OK ordre des refus, SQL, MinIO ». Pour chaque cause, une ligne `rejections` et aucune ligne `events`, `custody`, `outbox` ni objet `batches/` pour l'UUID refusé. Bilan : 261 refus en base = 261 refus déclarés.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  - tests/fenetre.py, 22 000 événements dans la fenêtre et 8 bits à 0,438 s du premier envoi. 60 refus 429 sur 60 puis fenêtre vide à 6 bits après 1,1 s.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  - Requêtes via le proxy Prometheus de Grafana, fenêtre de 30 min : hausse de `hk_logs_received_total` (1 057 407), `hk_ingestion_seconds_count` (1 976), `hk_pow_validations_total` (2 237), `hk_batches_total` (2 238), `hk_pow_difficulty` de 6 à 8 puis 6, `hk_pow_window_events` jusqu'à 43 500, `hk_rejections_total` sur les 7 causes.
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  - Après 60 s de charge, pic, intégration et panne : 0 ligne `events` avec adresse ou identifiant du générateur, 0 dans `rejections` et `audit_log`. 9 872 versions d'objets relues sur N1, N2 et N3 hors champ chiffré : 0 motif (`198.51.100.x`, `203.0.113.x`, `subject-NNN`, `user-NNN`). 0 ligne suspecte sur 1 808 lignes de `docker compose logs`. Contrôle borné aux motifs du générateur.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  - Même relecture : 0 occurrence de `HKDEV-`, `password=`, `Bearer `, `session_id=`, `api_key=`, `PRIVATE KEY` ou `AKIA` suivi de 16 caractères dans la base, les 9 872 versions d'objets et les journaux. 45 749 secrets masqués comptés. Les occurrences « AKIA » courtes trouvées dans le texte chiffré base64 ne sont pas des clés.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  - Hors charge : trois copies en 0,17 s (integration.py). Pendant 60 s à 15 000 év/s (version finale, volumes neufs) : 1 800 maillons, 1 800 objets par nœud ; délai entre `received_at` et la date MinIO de l'objet : N1 0,89 s, N2 1,59 s, N3 1,77 s au maximum, 0 lot au-delà de 5 s, file vidée 1,0 s après le dernier envoi. Au-delà de la cible (16 500 év/s), N2 et N3 dépassent 5 s (10,4 s et 7,2 s).
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  - tests/integration.py recalcule les cinq feuilles, la racine et le maillon via hklib à partir du lot signé et du parent SQL.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - tests/integration.py, 100 lots distincts envoyés par 16 clients, tous 202. count(*) = count(DISTINCT previous_hash).
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  - tests/integration.py a vérifié COMPLIANCE, tenté de supprimer la version exacte avec le compte racine et relu les octets inchangés sur les deux nœuds.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  - tests/integration.py « 3 contrats » et validateur `live_storage_status` PASS sur la copie de l'archive finale. War Room relue panneau par panneau sur la copie de l'archive précédente (mêmes tableaux) : zones 3 et 4 avec des séries et des lignes SQL.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  - `max_over_time(hk_db_secret_scan_suspects[30m])` = 0, avec 20 000 lignes examinées, pendant des lots mixtes contenant des secrets.

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - tests/integration.py, un octet changé dans une nouvelle version avec somme de contrôle recalculée. Restauration constatée en 3,631 s sur un passage.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - tests/integration.py, comparaison binaire avant/après, incident restored et source n2 dans audit_log avant tout appel manuel.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  - tests/panne.py, 202 pendant la panne, /health signale N2 indisponible et le proxy Prometheus de Grafana le confirme en 2,250 s.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - tests/panne.py, n2 présent dans la garde en 4,641 s après la commande de relance.
- [x] âge de la dernière vérification sous 15 s
  - `time() - hk_integrity_last_verification_timestamp` relevé toutes les 5 s pendant 15 min (charge de 60 s, pic, panne N2) : 9,1 s au maximum.
- [x] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  - tests/tableaux.py après altération (integration.py) et arrêt de cold-n2 : C = [1, 1, 0, 0,05 s, 1,85 s, 1], F = [1, 0, 1, 0, 0, 108]. La case F « N2 a rattrapé N1 » reste non nulle, car N2 contient aussi un manifeste par lot.

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - verifier.py retire successivement chaque en-tête et retrouve à chaque fois une nouvelle entrée forensic_denied avec la cause role, case ou reason.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - verifier.py et tests/integration.py, résultat masqué, preuve valide et contrat forensic-proof vérifié.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - verifier.py, HTTP 403 avec A seule, résultat déchiffré avec A et B et entrée decrypt allowed retrouvée par dossier.
- [x] export massif refusé
  - verifier.py, limit=101 renvoie 429.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - tests/integration.py, sujet unique, wrapped_key NULL et destroyed_at présent, données absentes de la réponse malgré les approbations. Archives identiques, preuve valide, maillon inchangé.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - tests/integration.py, une approbation et le jeton donnent 403. Deux approbations avec le jeton donnent 200, reçu retrouvé via /audit/access?action=erase.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  - tests/bilan.py recalcule `audit_log` (valide) et `custody` (1 974 maillons valides). `hk_chain_valid{chain="audit"}` = 1. Zone 5 de la War Room alimentée (relue sur la copie de l'archive précédente).
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  - tests/tableaux.py, fenêtre de 30 min via Grafana, requêtes de refus et d’export non nulles, quatre clés détruites, chaîne audit à 1. Le scan des secrets reste évalué séparément.

## Partie 6 — Tenir la charge et remettre

État au moment de la remise : **réussi** = case cochée avec sa preuve ; **manqué** = objectif mesuré et non atteint ; **à vérifier** = pas encore de preuve suffisante.

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  - **Débit tenu, p99 manqué.** Générateur officiel (`run_load`, lots mixtes de 500, 32 workers, délai de 10 s), version finale, volumes neufs, aucune autre charge : 15 000 év/s demandés, 900 000 événements envoyés en 59,96 s, **897 000 acceptés dans les 60 s** et 3 000 juste après (6 derniers lots), débit accepté 14 968,8 év/s, 1 800 lots en base sur 1 800, zéro 500, zéro refus. p50 serveur ≤ 0,15 s, **p99 serveur ≤ 1,0 s** (tranche de l'histogramme), 77 lots sur 1 800 sous 50 ms. Âge des lots à l'envoi : 27 à 87 s, car le générateur date tous ses lots avant une préparation d'environ 27 s ; un envoi de plus de 90 s environ fait donc dépasser les 120 s de fraîcheur. **Saturation** : 16 500 év/s demandés → 13 522 acceptés, envoi en 73 s, file qui grossit, copies N2/N3 > 5 s ; 18 000 → 6 336 acceptés, 848 lots refusés en 422 (âge à l'envoi 120 à 137 s). Dernier palier tenu : 15 000 év/s.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  - tests/charge.py 50000/3 sur la copie extraite de l'archive finale (code identique), projet Compose distinct : 300 lots en 5,3 s, fenêtre glissante jusqu'à 49 000 événements, 60 lots valides en 202, 240 lots à PoW invalide en 429, difficulté 8 puis retour à 6, 18 sondes healthy, maximum 243 ms. Le client n'a pas tenu le rythme de 50 000/s sur 3 s.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  - Validateur `live_metrics` et `live_metrics_dashboard` PASS (0 absente) sur la copie de l'archive finale. War Room relue panneau par panneau (16 panneaux, 5 zones) sur la copie de l'archive précédente : 12 requêtes Prometheus avec des séries, 4 requêtes SQL avec des lignes.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  - **Manqué.** Synthèse, C, F et G entièrement alimentées. Trois cases restent sans mesure. A « CPU utilisé » et B « Redémarrages » : cAdvisor sous Docker Desktop n'expose qu'une seule série `container_cpu_usage_seconds_total`, sans étiquettes de conteneur ; ces requêtes filtrent en plus le projet `hk2026-.+`. D « Refus déclarés = refus enregistrés ? » : `sum(hk_rejections_total)` = 261 et `hk_db_rows_rejections` = 261, mais la soustraction du tableau du jury oppose un vecteur sans étiquette à un vecteur étiqueté (`job`, `instance`, `server`) et ne renvoie aucune série. Le tableau du jury n'a pas été modifié.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  - Outils lus dans la copie du kit identique au ZIP officiel (le dossier du kit n'a pas de validator-public). `preflight --stage final` : 6 contrôles PASS, **FAIL** sur `preuves_cochees`, car les cases non prouvées restent volontairement vides. `validate.py --submission <copie extraite de l'archive> --base-url http://localhost:19443` : **PASS 11/11**, dont health, metrics, metrics_dashboard, storage_status et integrity_status.
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  - Archive produite par `remettre.py`, extraite dans un dossier neuf : 79 entrées identiques octet pour octet aux sources. Projet Compose distinct (`-p`), volumes neufs, `.env` neuf aux secrets aléatoires. Construction `--pull=false` avec `build.network: none` réussie, puis `up -d --pull never` : **healthy en 26 s**, 11 services actifs, storage-init terminé avec le code 0, 6 lots du générateur en 202. **Reste pour l'équipe** : le même essai réseau du poste réellement coupé (script `AMAN_candidat\test-hors-ligne.ps1`, hors archive).
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  - README : démarrage, arrêt, choix techniques et de vie privée, limites, outils d'assistance dont l'IA. Contrôle des entrées du ZIP : ni `.env`, ni `tmp/`, ni `.pem`, `.key`, `.p12`, `.pfx`, ni bloc `PRIVATE KEY`, ni aucune des valeurs secrètes du `.env` local, ni chemin personnel.



## Écarts par rapport au sujet

| Partie | Vérifié ou corrigé | Réserve |
|---|---|---|
| 1 | Construction Compose complète avec --pull=false, 12 services, cinq rôles uniques, 2 ports. Somme des limites calculée sur docker compose config, 4 vCPU et 6 080 Mio. | Machine connectée. SHA256SUMS.txt absent même du ZIP, verify-kit.py échoue. Archive de remise testée dans un dossier neuf (partie 6), sans couper le réseau du poste. |
| 2 | Les sept causes ont été déclenchées. Pour les six premiers refus, tests/integration.py vérifie un rejet en base et aucune ligne events, custody, outbox ni objet batches pour cet UUID. Pour le rejeu, un seul lot de cinq événements subsiste. | Fenêtre glissante testée aux bornes 20 000 et 20 001, puis expiration à 1 000 ms. Retour à 6 observé après les pics. La mesure HTTP de bascule figure en partie 2. |
| 3 | Contrats health, storage et forensic vérifiés sur réponses JSON, HMAC, chiffrement par personne, copie des manifestes et contrôle des versions WORM. Réplication isolée observée en 0,174 s. | En charge, l'âge de la file dépasse 5 s. La lecture binaire des trois copies et le contrôle des fuites portent sur des lots témoins. |
| 4 | Vérification forcée de 2 737 objets avec 0 non vérifié, deux chaînes valides. Reprise sur échec de copie et contrôle automatique de N1. | La vérification exhaustive tient le même verrou que le contrôle périodique. Le délai maximal sur une longue période ou sous saturation reste à démontrer. |
| 5 | Tests de recherche, quota, refus, deux approbations, effacement et preuve chaînée. Le compte Grafana n'a ni SELECT sur subject_keys ni UPDATE sur custody. | Les requêtes de recherche partagent un verrou de quota. La latence sous concurrence et les accès après expiration Hot ne sont pas garantis. |
| 6 | tests/officiel.py, auto-test et validation HTTP PASS, 14 + 15 noms exposés. Les cinq fonctions de test utilisent les vrais vecteurs. | Objectifs de débit et p99 non atteints. Préflight final en FAIL sur les seules cases non prouvées ; archive extraite validée à 11/11. |

## Mesures intermédiaires sur Docker Desktop

Chaque lot normal contient 500 événements. Les chiffres sont ceux du client officiel. Le débit divise les événements acceptés par le temps réel d’envoi, qui peut différer de la durée cible. Les volumes sont conservés entre essais et le client partage le poste. Ces campagnes ne permettent pas d'attribuer un gain à une modification isolée.

| Version | Cible év/s × secondes | Acceptés / envoyés | Débit accepté év/s | p99 client ms |
|---|---:|---:|---:|---:|
| Initiale | 1 500 × 5 | 15 / 15 | 1 585,4 | 80,58 |
| Initiale | 7 500 × 6 | 90 / 90 | 7 505,7 | 1 117,99 |
| Initiale | 15 000 × 10 | 300 / 300 | 10 228,4 | 2 982,53 |
| Pipeline SQL | 1 500 × 5 | 15 / 15 | 1 590,1 | 92,17 |
| Pipeline SQL | 7 500 × 6 | 90 / 90 | 7 500,0 | 529,31 |
| Pipeline SQL | 15 000 × 10 | 300 / 300 | 12 129,7 | 2 070,45 |
| Pipeline SQL | 15 000 × 60 | 1 544 / 1 800 | 8 494,3 | 3 357,27 |
| Concurrence limitée et index réduits | 1 500 × 5 | 15 / 15 | 1 582,5 | 140,62 |
| Concurrence limitée et index réduits | 7 500 × 6 | 90 / 90 | 7 502,4 | 220,30 |
| Concurrence limitée et index réduits | 15 000 × 10 | 300 / 300 | 10 511,4 | 2 253,22 |
| Concurrence limitée et index réduits | 15 000 × 60 | 1 398 / 1 800 | 7 816,1 | 4 687,13 |

Les deux essais longs intermédiaires ont duré 90,885 s et 89,431 s après préparation. Le générateur horodate le corpus avant sa préparation. Les compteurs clock ont augmenté de 256 puis 402, en accord avec les 422. Aucun 500 à l'ingestion. Aucun lot accepté dans le compartiment serveur ≤ 50 ms sur ces deux essais. La première campagne a enregistré des 503 sur /health. Sur la deuxième, 217 sondes healthy, maximum 524 ms, retard maximal échantillonné de 31,17 s contre 83,58 s précédemment. Le temps CPU du processus API a augmenté de 61,92 s puis de 89,68 s sur les fenêtres de mesure incluant la préparation. Le débit et le coût CPU ont donc régressé sur l'essai long malgré la meilleure disponibilité.

## Observabilité

- Les 13 cibles Prometheus ont été vues up. Le pilote overlayfs de Docker Desktop ne fournit pas les fichiers layerdb/mount-id attendus par cAdvisor. Les mesures par conteneur des cases A et B restent absentes. Les limites ont été contrôlées via Compose et les consommations ponctuelles via docker compose stats.
- En D, la soustraction entre sum(hk_rejections_total) sans étiquettes et hk_db_rows_rejections avec les étiquettes du serveur ne renvoie aucune série. Les deux compteurs sont disponibles séparément. Au redémarrage de l'API, les compteurs par cause repartent des lignes de rejections.
- En F, la différence du nombre d'objets entre N1 et N2 inclut les manifestes propres aux archives froides. Pour le rattrapage, contrôler les versions enregistrées et la file outbox.
- En G, le marqueur initial de masquage a déclenché le détecteur SQL. Le nouveau marqueur donne 0 suspect sur le dernier échantillon contrôlé. Les anciennes valeurs restent dans les fenêtres historiques. Aucun tableau du jury n'a été modifié.

## Dernière campagne sur l’image avec relecture des copies retardées

`docker compose build --pull=false` a construit les deux services Python. La comparaison des sept fichiers du dossier jury avec le socle donne sept fichiers identiques. Les fichiers du kit extrait présents dans le ZIP ont tous le même contenu. Les outils officiels manquants ont été lus dans ce ZIP, hors du dossier du projet.

Les essais fonctionnels ont précédé la charge. `tests/integration.py` a mesuré 0,167 s du début de la requête à la présence des trois confirmations SQL pour le lot témoin. La restauration automatique a pris 4,384 s, détection incluse. La vérification manuelle suivante a relu 4 707 objets sans erreur. `tests/panne.py` a mesuré 2,141 s pour constater la panne via Grafana et 7,640 s pour le rattrapage après redémarrage.

| Cible év/s × s | Acceptés / envoyés | Év/s acceptés | p99 client ms | Lots serveur ≤ 50 ms | Retard maximal observé s | CPU API s |
|---|---:|---:|---:|---:|---:|---:|
| 1 500 × 5 | 15 / 15 | 1 587,8 | 199,48 | 4 | 0,000 | 1,50 |
| 7 500 × 6 | 90 / 90 | 7 485,8 | 657,84 | 28 | 0,274 | 4,97 |
| 15 000 × 10 | 300 / 300 | 10 753,5 | 2 271,52 | 1 | 5,128 | 14,29 |
| 15 000 × 60 | 1 247 / 1 800 | 6 808,3 | 4 587,43 | 0 | 37,284 | 91,97 |

Le dernier essai long a duré 91,579 s d'envoi après génération. Les 553 réponses 422 correspondent exactement à la hausse du compteur clock de 667 à 1 220. Les 217 sondes de santé ont répondu healthy en 677 ms au maximum. La file était vide au contrôle effectué 19,43 s après l'envoi. Le compteur des lots terminés en 2,5 s au plus est passé de 512 à 1 497, le compteur total de 512 à 1 759. **262 des 1 247 lots acceptés ont dépassé 2,5 s côté serveur**. Le p99 serveur est donc supérieur à 2,5 s. La dernière borne finie de l'histogramme ne permet pas de donner sa valeur exacte.

Au pic programmé à 50 000 événements/s, les 300 requêtes ont pris 5,889 s. Maximum observé de la fenêtre glissante de réception, 48 000 événements. Les 60 lots valides ont reçu 202 et les 240 invalides 429. Les 17 sondes ont répondu healthy, maximum 482 ms. Retard maximal observé de 2,536 s. CPU API de 5,78 s sur la fenêtre. La difficulté a atteint 8 puis est revenue à 6. Le client échantillonne les jauges, des pointes entre deux lectures restent possibles.

## Bilan après charge

La commande de lecture de tests/bilan.py documentée dans README.md a donné les résultats suivants avant le dernier passage de verifier.py.

- 6 420 maillons, 6 420 parents distincts, 6 420 métadonnées de triple copie, aucune ligne outbox. Somme des effectifs et décompte Hot identiques à 2 995 215 événements. Les deux chaînes recalculées sont valides, dont 86 entrées d'audit.
- Quatre clés détruites sans wrapped_key restant, quatre incidents et quatre résolutions. Aucun marqueur DEV détecté par le contrôle SQL ciblé. Dans PowerShell, `docker compose logs --no-color | Select-String 'HKDEV-|subject-[0-9]{3}|user-[0-9]{3}|198\.51\.100\.|203\.0\.113\.' | Measure-Object` a compté zéro ligne. Ce contrôle est borné aux motifs indiqués.
- Validation officielle après charge, PASS. Onze services actifs, storage-init terminé avec code 0. Après le dernier verifier.py, 6 424 objets N1 et 12 848 sur chaque archive froide, retards à zéro et aucun incident ouvert. Les données synthétiques sont conservées dans les volumes AMAN.

## Requête de détection des secrets (hk_db_secret_scan)

La requête de `monitoring/exporters/postgres-queries.yaml` regroupe l'échantillon (mêmes 20 000 lignes au plus des 2 dernières minutes) par texte, applique la même expression régulière une fois par texte distinct et additionne les occurrences. Les noms de métriques et de colonnes ne changent pas.

- Équivalence : dans une transaction REPEATABLE READ annulée sur la base du labo, 19 800 lignes réelles re-datées, plus 200 lignes de doublons (mot de passe, Bearer, clé privée, AKIA, marqueur de masquage, NULL). Requête du kit et requête groupée : `(134, 20000)` toutes les deux, sur deux passages alternés.
- Coût de la requête seule, 15 exécutions par passage : 344 à 487 ms pour celle du kit, 6 à 11 ms pour la version groupée. Les données de la base ne comptaient que 5 textes masqués distincts.
- Charge de 15 000 év/s × 10 s sur le labo, une seule charge à la fois, l'exporteur utilisant la nouvelle requête. Les requêtes SQL de suivi passent de 4 290 ms (240 lots, avant) à 574 ms (300 lots, après). CPU TimescaleDB par lot : 46 ms puis 41 ms. Débit accepté : 11 985 puis 11 502 év/s. p99 client : 2 200 puis 1 678 ms. Toutes les réponses en 202, aucune sonde de santé en échec. Les deux essais n'ont pas le même nombre de lots, donc aucun gain de débit de bout en bout n'est revendiqué.
- Limite : comme dans la requête du kit, `ORDER BY received_at DESC LIMIT 20000` peut choisir des lignes différentes en cas d'égalité d'horodatage au-delà de 20 000 lignes.

## Corrections de fin de parcours : mesures avant et après

Chaque ligne est un essai de 60 s à 15 000 év/s du générateur officiel (`run_load`, lots mixtes de 500, 32 workers, délai de 10 s), sur volumes neufs, une seule charge à la fois. Le CPU est la moyenne cgroup pendant l'envoi, la mémoire le pic cumulé de tous les conteneurs. Un seul essai par ligne : les écarts de débit entre essais sont du même ordre que certains effets mesurés.

| Version | 202 / envoyés = en base | Débit accepté év/s | Serveur p50 | Lots ≤ 50 ms | Copie max N1 / N2 / N3 s | Santé max s | CPU vCPU | Mémoire Gio |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Avant (requête des secrets déjà optimisée) | 1 800 / 1 800 | 13 217 | ≤ 2,5 s | 7 | 19,1 / 44,5 / 36,3 | 0,49 | 1,87 | 3,8 |
| Sans relecture hors reprise, paquets de 12 | 1 800 / 1 800 | 14 610 | ≤ 0,5 s | 36 | 1,7 / 23,9 / 25,8 | 0,57 | 1,86 | 3,3 |
| + limites CPU rééquilibrées | 1 800 / 1 800 | 13 436 | ≤ 2,5 s | 11 | 3,5 / 9,7 / 15,3 | 0,25 | 1,89 | 3,3 |
| 8 transactions au lieu de 4 (abandonné) | 1 800 / 1 800 | 14 286 | ≤ 0,5 s | 7 | 7,1 / 19,5 / 17,6 | 0,68, 1 sonde non healthy | 1,83 | 3,3 |
| Archive précédente (lignes 2 et 3) | 1 800 / 1 800 | 13 004 | ≤ 2,5 s | 4 | 1,5 / 10,1 / 8,8 | 0,27 | 1,88 | 3,4 |
| Lot gardé en mémoire pour les copies, file outbox en LZ4, encodeurs JSON et HMAC préparés une fois | 1 800 / 1 800 | 14 689 | ≤ 0,25 s | 21 | 0,9 / 1,5 / 3,0 | 0,25 | 1,81 | 3,4 |
| **Version finale** : + nonces du lot tirés en un seul appel | 1 800 / 1 800 | **14 969** | ≤ 0,15 s | 77 | **0,9 / 1,6 / 1,8** | 0,24 | 1,83 | 3,0 |

- Relecture : MinIO refuse lui-même une écriture dont le SHA-256 annoncé est faux (`XAmzContentChecksumMismatch`, essayé sur N1, N2 et N3). Les objets ne sont donc plus relus quand la file dépasse 2 s, ce qui doublait le travail de MinIO pendant la saturation. Les copies de reprise après panne ou échec restent relues.
- Limites CPU (total inchangé : 4 vCPU, 6 080 Mio) : MinIO de 0,25 à 0,35, TimescaleDB de 1,30 à 1,05, Prometheus de 0,20 à 0,15. Sous charge, cold-n2 et cold-n3 étaient bridés dans 64 % des périodes CFS, contre 7 % pour hot et l'API. TimescaleDB consommait environ 0,63 vCPU.
- Aucun contrôle n'a été desserré : signature, PoW adaptative, fraîcheur de 120 s, refus sans écriture, masquage, chiffrement, garde, WORM, audit, double approbation et crypto-effacement sont inchangés et repassés par tests/integration.py.
- Cause principale trouvée par profil (cProfile) : chaque chiffrement appelait `os.urandom(12)`, soit 500 appels système par lot. Chacun libérait le GIL au profit des threads de copie MinIO, et la boucle d'ingestion attendait de le récupérer (seal : 23,5 s cumulées pour 0,8 s de chiffrement réel). Les nonces sont désormais tirés en un seul appel de 12 × n octets ; chacun reste aléatoire et unique, sur 96 bits.
- Essais abandonnés : 2 processus de calcul (7 904 év/s, quota API dépassé), service de copie séparé (8 377 év/s), 8 transactions concurrentes (14 286 év/s, copies plus lentes), API à 1,35 vCPU (14 206 à 14 843 év/s, sans gain fiable).
- Aucune mesure électrique n'a été faite. Aucune économie d'énergie n'est revendiquée.
