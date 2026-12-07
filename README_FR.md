# TokenForge Sentinel (Documentation Française)

**Atelier d'Observabilité Cryptographique OAuth2 / JWT & Sécurité de Session — Zéro Dépendance**

TokenForge Sentinel est un laboratoire d'ingénierie en sécurité applicative et d'observabilité du cycle de vie des jetons, conçu exclusivement avec la **bibliothèque standard Python 3** et **HTML5 / CSS3 / JavaScript ES6+ natif** (aucun `pip install`, `npm install`, ni paquet externe). Il illustre les failles critiques OAuth2/JWT (`alg=none`, confusion d'algorithme `RS256` -> HMAC, dérive d'horloge, confusion d'audience/émetteur, élévation de `scope`, rotation de clés et rejeu `jti`) ainsi qu'un moteur de vérification strict en 9 étapes adossé à SQLite.

---

## Architecture

| Fichier | Rôle |
| :--- | :--- |
| [token_analyzer.py](token_analyzer.py) | Parseur JWT Base64URL strict, signature/vérification HMAC-SHA256 à temps constant (`hmac.compare_digest`), garde anti-confusion d'algorithme, registre de rotation `KeyRing`, cache anti-rejeu `ReplayTracker` et agrégateur de percentiles (`p50`, `p95`, `p99`). |
| [server.py](server.py) | Couche SQLite thread-safe (`tokenforge.db` en mode WAL) pour `signing_keys`, `jti_replay_window` et `audit_logs` ; serveur HTTP `ThreadingHTTPServer` et service statique protégé contre le path traversal. |
| [run.py](run.py) | Point d'entrée CLI (`127.0.0.1:8102`), initialisation/amorçage réaliste (`--reseed`) et suite d'auto-tests unitaires et HTTP (`--self-test`). |
| [web/index.html](web/index.html), [web/css/style.css](web/css/style.css), [web/js/app.js](web/js/app.js) | Interface atelier : émetteur de jetons, vérificateur strict avec trace en 9 étapes, inspecteur JWT colorisé, déclencheurs d'attaques/falsification en un clic, graphiques analytiques et explorateur de journaux d'audit. |

---

## Pipeline de Vérification Stricte (9 Étapes)

Chaque requête sur `POST /api/tokens/verify` exécute ces contrôles dans l'ordre :

1. **Structure (`structure`)** : Vérifie exactement 3 segments Base64URL (`header.payload.signature`) et des objets JSON valides (`MALFORMED_TOKEN`).
2. **Garde d'Algorithme (`algorithm`)** : Rejette `alg=none` (`ALG_NONE_DOWNGRADE`), les algorithmes asymétriques comme `RS256`/`ES256`/`EdDSA` (`ALG_CONFUSION`) et tout algorithme hors liste blanche `HS256` (`UNSUPPORTED_ALG`).
3. **Cycle de Vie des Clés (`key_status`)** : Vérifie le `kid` dans `KeyRing` :
   - `active` (`k-2026-q4-primary`) : signature + vérification.
   - `grace` (`k-2026-q3-grace`) : vérification seule pendant la période de grâce (`KEY_ROTATION_GRACE`).
   - `retired` (`k-2026-q1-retired`) : rejet strict (`KEY_RETIRED`).
4. **Signature Cryptographique (`signature`)** : Vérification `hmac.compare_digest` en temps constant sur `header_b64.payload_b64` (`SIGNATURE_INVALID`).
5. **Émetteur (`issuer`)** : Correspondance exacte avec `expected_iss` (`ISSUER_MISMATCH`).
6. **Audience (`audience`)** : Correspondance stricte avec `expected_aud` sur chaîne ou liste (`AUDIENCE_MISMATCH`).
7. **Temporel & Dérive d'Horloge (`temporal`)** : Contrôle `exp > nbf` et tolérance bornée `clock_skew_seconds` (défaut `30s`, max `120s`) : avertissements `CLOCK_SKEW_GRACE_EXP` / `CLOCK_SKEW_GRACE_NBF` dans la fenêtre, rejets `CLOCK_SKEW_EXCEEDED`, `TOKEN_EXPIRED`, `NBF_NOT_YET_VALID` ou `IAT_IN_FUTURE` au-delà.
8. **Portées OAuth2 (`scope`)** : Vérifie la présence de tous les `required_scopes` (`SCOPE_INSUFFICIENT`).
9. **Anti-Rejeu `jti` Sûr Pré-Auth (`replay`)** : Le `jti` n'est consommé dans `jti_replay_window` *qu'après* validation de la signature et des claims (empêchant un attaquant non authentifié de brûler le `jti` d'une victime), puis bloque tout rejeu avec `JTI_REPLAY_DETECTED`.

---

## Démarrage Rapide

```bash
# 1. Vérification syntaxique Python
python3 -m py_compile token_analyzer.py server.py run.py

# 2. Exécution des auto-tests unitaires et HTTP
python3 run.py --self-test

# 3. Initialisation de tokenforge.db, amorçage des scénarios et démarrage sur 127.0.0.1:8102
python3 run.py
```

Ouvrez ensuite **http://127.0.0.1:8102** dans votre navigateur.

Pour réinitialiser et réamorcer la base d'audit :

```bash
python3 run.py --reseed
```

---

## API REST

| Méthode & Route | Description |
| :--- | :--- |
| `GET /api/health` | État du service, uptime, chemin SQLite, nombre d'événements d'audit, fenêtre `jti` active et `kid` actif/grâce. |
| `GET /api/keys` | Métadonnées publiques de rotation des clés (`kid`, `status`, `alg`, `notes`). Aucun secret HMAC exposé. |
| `POST /api/tokens/issue` | Émet un jeton `HS256` (`iss`, `aud`, `sub`, `iat`, `nbf`, `exp`, `jti`, `scope`) et journalise un événement `ISSUE`. |
| `POST /api/tokens/verify` | Exécute la vérification en 9 étapes et journalise un événement `VERIFY` avec latence et code raison. |
| `GET /api/audit-logs` | Journaux paginés et filtrables (`limit`, `offset`, `outcome`, `reason_code`, `search`). |
| `GET /api/analytics/failure-modes` | Agrège les motifs de rejet, pourcentages, percentiles de latence (`min`, `avg`, `p50`, `p95`, `p99`, `max`), usage des clés et dérive d'horloge. |
