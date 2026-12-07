# TokenForge Sentinel — Identity & Session Security Interview Walkthrough (EN & FR)

Use this bilingual engineering walkthrough to explain OAuth2, OIDC, JWT, and session-management internals in Principal/Staff Application Security & Identity Systems interviews, backed directly by **TokenForge Sentinel**.

---

## Part 1 — English Walkthrough (Principal AppSec & Identity Engineering)

### 1. Why `alg=none` and Algorithm Confusion (`RS256` -> `HS256`) Still Happen
- **The Flaw**: Legacy or misconfigured JWT libraries trust the **unauthenticated** `alg` header inside the token to decide *how* to verify the token.
  - **`alg=none`**: An attacker sets `"alg": "none"` and strips the signature segment. If the verifier skips signature checks when `alg == "none"`, arbitrary claims are accepted.
  - **Key Confusion (`RS256` -> `HS256`)**: The server holds an RSA public key (meant to *verify* `RS256` tokens). An attacker signs a forged payload with **HMAC-SHA256 using the public RSA key as the symmetric secret** and sets `"alg": "HS256"`. A naive verifier reads `alg`, feeds the public key into `HMAC()`, and validates the attacker's signature.
- **How TokenForge Sentinel Fixes It**:
  - In `token_analyzer.py`, `TokenAnalyzer.verify_token` enforces a strict **server-side algorithm allowlist** (`ALLOWED_ALGORITHMS = ("HS256",)`) *before* key lookup or signature verification, explicitly classifying `alg=none` (`ALG_NONE_DOWNGRADE`) and asymmetric headers (`ALG_CONFUSION`).
  - Keys are typed/managed inside `KeyRing` with explicit `alg` and `status` (`active`, `grace`, `retired`).

### 2. Constant-Time Signature Comparison & Pre-Auth-Safe Replay Defense
- **Timing Side-Channels**: String equality (`==`) short-circuits on the first mismatched byte, leaking HMAC tag bytes via timing analysis. TokenForge uses `hmac.compare_digest(provided_sig, expected_sig)` over the exact ASCII `header_b64.payload_b64` bytes.
- **Pre-Auth JTI Poisoning (Subtle Production Bug)**:
  - Many engineers check/insert `jti` into Redis/SQLite *before* verifying the signature. An attacker can sniff or guess a valid `jti`, send garbage signatures with that `jti`, and cause Denial-of-Service when the legitimate client presents the real token.
  - **TokenForge Fix**: Step 9 (`replay`) in `token_analyzer.py` explicitly checks `if prior_failures or not sig_verified: REPLAY_DEFERRED`, ensuring only cryptographically authentic, claim-valid tokens consume a `jti` slot in `jti_replay_window`.

### 3. Confused Deputy Prevention (`iss`, `aud`, `scope`)
- **The Flaw**: A valid token minted by your IdP for `billing-internal` is replayed against `admin-gateway`. If the verifier only checks the signature and `exp`, the token succeeds across service boundaries.
- **TokenForge Fix**:
  - Strict `iss` matching (`ISSUER_MISMATCH`).
  - Strict `aud` membership validation (`AUDIENCE_MISMATCH`), supporting both string and array `aud` claims.
  - Subset `scope` verification (`SCOPE_INSUFFICIENT`) enforcing least privilege per endpoint.

### 4. Clock Skew (`nbf` / `exp`) vs. Replay Window Sizing
- Distributed microservices experience NTP clock drift. Rejecting at `0s` tolerance causes intermittent `401` spikes (`nbf` 3 seconds in the future). Setting tolerance too wide (e.g. `15 minutes`) widens the replay window and delays revocation.
- **TokenForge Design**: Bounded `clock_skew_seconds` (default `30s`, capped at `MAX_CLOCK_SKEW_SECONDS = 120s`). Events inside the grace margin emit `WARN` (`CLOCK_SKEW_GRACE_NBF` / `CLOCK_SKEW_GRACE_EXP`) so SRE/AppSec teams observe NTP drift before it turns into an outage, while keeping `jti_replay_window` retention pinned to `exp + skew`.

### 5. Zero-Downtime Key Rotation (`active` -> `grace` -> `retired`)
- Rotating keys immediately breaks in-flight valid tokens minted seconds earlier.
- **TokenForge Lifecycle**:
  - `active` (`k-2026-q4-primary`): Signs new tokens and verifies existing ones.
  - `grace` (`k-2026-q3-grace`): Cannot mint new tokens (`allow_non_active_kid=False`), but verifies in-flight tokens with a `KEY_ROTATION_GRACE` telemetry warning so operators can confirm traffic has drained before retiring.
  - `retired` (`k-2026-q1-retired`): Hard-rejected (`KEY_RETIRED`).

### 6. Stateless JWTs vs. Stateful Sessions (Architectural Trade-off Question)
- **Interview Answer**: Pure stateless JWTs cannot be instantaneously revoked without either (a) short TTLs (`1–5 min`) paired with stateful refresh-token rotation + reuse detection, or (b) a stateful `jti`/session revocation store (like TokenForge's `jti_replay_window` or Redis). For high-assurance actions (payments, key rotation), prefer short-lived sender-constrained tokens (DPoP / mTLS) or opaque reference tokens backed by a central session store.

---

## Partie 2 — Guide d'Entretien en Français (Ingénierie Sécurité Identité & Session)

### 1. Pourquoi `alg=none` et la confusion d'algorithme (`RS256` -> `HS256`) existent encore
- **La faille** : Des bibliothèques JWT mal configurées font confiance à l'en-tête **non authentifié** `alg` du jeton pour choisir la méthode de vérification.
  - **`alg=none`** : L'attaquant modifie l'en-tête en `"alg": "none"` et supprime la signature.
  - **Confusion de clé (`RS256` -> `HS256`)** : Le serveur dispose d'une clé publique RSA (destinée à vérifier `RS256`). L'attaquant signe un payload forgé en HMAC-SHA256 avec cette **clé publique comme secret partagé** et indique `"alg": "HS256"`.
- **Réponse TokenForge Sentinel** :
  - `token_analyzer.py` applique une **liste blanche stricte côté serveur** (`ALLOWED_ALGORITHMS = ("HS256",)`) avant toute recherche de clé, classifiant explicitement `ALG_NONE_DOWNGRADE` et `ALG_CONFUSION`.

### 2. Comparaison en temps constant & protection anti-rejeu sûre pré-authentification
- **Canaux auxiliaires temporels** : `hmac.compare_digest` évite la fuite octet par octet d'un tag HMAC.
- **Empoisonnement de `jti` pré-authentification** : Enregistrer un `jti` avant de vérifier la signature permet à un attaquant d'invalider les jetons légitimes par déni de service. TokenForge ne consomme le `jti` dans `jti_replay_window` qu'après réussite cryptographique et sémantique (`REPLAY_DEFERRED` en cas d'échec préalable).

### 3. Prévention du « Confused Deputy » (`iss`, `aud`, `scope`)
- Un jeton valide émis pour `billing-internal` ne doit jamais être accepté par `admin-gateway`. TokenForge vérifie systématiquement `iss` (`ISSUER_MISMATCH`), `aud` (`AUDIENCE_MISMATCH`) et les droits minimaux `scope` (`SCOPE_INSUFFICIENT`).

### 4. Dérive d'horloge (`clock_skew_seconds`) et rotation de clés sans coupure
- **Dérive NTP** : TokenForge borne la tolérance à `30s` (max `120s`), journalise les cas limites en `WARN` (`CLOCK_SKEW_GRACE_EXP` / `CLOCK_SKEW_GRACE_NBF`) pour détecter les dérives d'horloge avant la panne, et aligne la rétention `jti` sur `exp + skew`.
- **Cycle de rotation (`active` -> `grace` -> `retired`)** : La clé `k-2026-q3-grace` continue de vérifier les jetons en vol tout en émettant `KEY_ROTATION_GRACE` ; une fois le trafic drainé dans l'observabilité, la clé passe `retired` (`KEY_RETIRED`).

### 5. Questions fréquentes en entretien & réponses rapides
- **Pourquoi stocker un `token_fingerprint` SHA-256 dans `audit_logs` plutôt que le jeton brut ?**
  Pour éviter qu'une fuite des journaux d'audit n'expose des bearer tokens encore actifs (principe de minimisation des secrets dans la télémétrie).
- **Comment gérer la révocation immédiate avec des JWT ?**
  TTL court (1–5 min) + rotation de refresh tokens avec détection de réutilisation, ou liste de révocation/rejeu indexée par `jti` (ou `sid`) bornée par `exp`, comme `jti_replay_window`.
