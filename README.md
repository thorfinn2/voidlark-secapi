# Void Lark API

API d'outils réseau **passifs** (VLSM, DNS, TLS, en-têtes HTTP), protégée contre le SSRF : elle calcule, interroge et note, elle ne scanne pas et n'exploite rien.

[![CI](https://github.com/thorfinn2/voidlark-secapi/actions/workflows/ci.yml/badge.svg)](https://github.com/thorfinn2/voidlark-secapi/actions/workflows/ci.yml)
[![CodeQL](https://github.com/thorfinn2/voidlark-secapi/actions/workflows/codeql.yml/badge.svg)](https://github.com/thorfinn2/voidlark-secapi/actions/workflows/codeql.yml)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)
[![Couverture](https://img.shields.io/badge/couverture-83%25-green.svg)](#qualité)

*A FastAPI toolbox for subnetting, DNS, TLS and HTTP security headers, with a strict SSRF guard. 100 tests, 83 % coverage. Redis, Clerk and MongoDB are optional in local development.*

## À quoi ça sert

C'est une boîte à outils réseau, utilisable depuis un navigateur ou un script. Elle calcule des plans d'adressage, interroge le DNS, lit un certificat TLS et note les en-têtes de sécurité d'un site. Elle ne scanne pas et n'exploite rien.

Exemple : on lui donne le réseau `192.168.10.0/24` et les besoins (50 postes, 20 postes, une liaison de 2 adresses entre routeurs). Elle renvoie le plan de découpage VLSM. On peut aussi lui donner un site : elle indique si son certificat TLS expire bientôt, et quels en-têtes de sécurité manquent.

```bash
curl -s localhost:8000/v1/subnet/vlsm \
  -H 'content-type: application/json' \
  -d '{"network":"192.168.10.0/24","requirements":[{"name":"postes","hosts":50},{"name":"wifi","hosts":20},{"name":"lien_routeurs","hosts":2}]}'
```

Écrite pour pouvoir être servie sur `api.voidlark.me`. Aucun déploiement public n'est effectué depuis ce dépôt : la démonstration se fait en local.

Auteur : **Void Lark**.

L'API calcule des plans d'adressage, interroge le DNS public, lit le certificat TLS présenté par un hôte et note les en-têtes HTTP de sécurité. Elle ne scanne pas de ports, n'exploite aucune faille et n'envoie pas de charge utile. Chaque cible HTTP ou TLS est refusée si elle n'est pas une adresse publique.

## Fonctions

| Méthode et chemin | Rôle | Authentification |
| --- | --- | --- |
| `POST /v1/subnet/info` | Masque, plage d'hôtes, diffusion | Facultative |
| `POST /v1/subnet/vlsm` | Découpage VLSM | Facultative |
| `POST /v1/dns/lookup` | A, AAAA, MX, TXT, CAA | Facultative |
| `POST /v1/tls/inspect` | Certificat feuille et session TLS | Facultative |
| `POST /v1/headers/audit` | En-têtes de sécurité et note A+ à F | Facultative |
| `GET /v1/history` | Analyses de l'utilisateur | Clerk, obligatoire |
| `GET /health`, `GET /ready` | Vivacité et dépendances | Non |

Un jeton valide sur une route publique enregistre le résumé dans l'historique. Sans jeton, rien n'est conservé. La documentation interactive est sur `/docs`, le schéma OpenAPI sur `/openapi.json` ; ces trois routes sont désactivées quand `ENVIRONMENT=production` (réactivation : `ENABLE_DOCS=true`).

## Pile

- Python 3.12, FastAPI, Uvicorn
- Redis (Heroku Key-Value Mini, variable `REDIS_URL`) avec repli mémoire hors production
- MongoDB Atlas M0 (`MONGODB_URI`) pour l'historique
- Clerk : vérification JWT RS256 via JWKS, sans secret d'API
- Sentry, organisation hébergée dans l'UE (`SENTRY_DSN`)
- Journaux JSON compatibles avec un pipeline Datadog
- Doppler pour injecter la configuration
- Hébergement prévu : dyno Heroku Eco, sans déploiement effectué depuis ce dépôt

## Démarrage local

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header --no-access-log
```

Sans `REDIS_URL` ni `MONGODB_URI`, le limiteur et l'historique restent en mémoire : c'est le mode de développement. En `ENVIRONMENT=production`, l'absence de Redis ferme le service (HTTP 503) plutôt que de laisser passer un trafic non limité.

Avec Doppler :

```bash
doppler setup
doppler run -- uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header --no-access-log
```

Le détail des variables, du projet Doppler et du dyno Eco est dans [docs/doppler.md](docs/doppler.md) et [docs/heroku.md](docs/heroku.md).

## Exemples

```bash
curl -s localhost:8000/v1/subnet/info \
  -H 'content-type: application/json' \
  -d '{"cidr":"192.168.1.10/24"}'

curl -s localhost:8000/v1/subnet/vlsm \
  -H 'content-type: application/json' \
  -d '{"network":"192.168.0.0/24","requirements":[{"name":"lan","hosts":100},{"name":"wifi","hosts":50}]}'

curl -s localhost:8000/v1/dns/lookup \
  -H 'content-type: application/json' \
  -d '{"name":"example.com","record_types":["A","MX","TXT"]}'

curl -s localhost:8000/v1/tls/inspect \
  -H 'content-type: application/json' \
  -d '{"host":"example.com","port":443}'

curl -s localhost:8000/v1/headers/audit \
  -H 'content-type: application/json' \
  -d '{"url":"https://example.com"}'
```

Réponses typiques (rejouées en local, `request_id` omis) :

`POST /v1/subnet/vlsm` avec `192.168.0.0/24`, 100 hôtes puis 50 :

```json
{
  "base": "192.168.0.0/24",
  "allocations": [
    {"name": "lan",  "network": "192.168.0.0/25",   "usable_hosts": "126"},
    {"name": "wifi", "network": "192.168.0.128/26", "usable_hosts": "62"}
  ],
  "remaining_addresses": "64",
  "next_available": "192.168.0.192"
}
```

Une cible non publique est refusée avant toute connexion :

```bash
curl -s localhost:8000/v1/headers/audit \
  -H 'content-type: application/json' \
  -d '{"url":"http://169.254.169.254/"}'
```

```json
{"error":{"code":"ssrf_blocked","message":"Adresse non publique refusée.","details":{}}}
```

L'historique :


```bash
curl -s localhost:8000/v1/history -H "authorization: Bearer $CLERK_JWT"
```

Les erreurs ont la forme `{"error":{"code":"...","message":"...","request_id":"...","details":{}}}`.

## Sécurité des requêtes sortantes

Avant toute connexion, l'API :

1. n'accepte que `http` et `https`, sans identifiant dans l'URL, sur les ports 80 et 443 (TLS : 443 et 8443) ;
2. refuse les IP obfusquées (décimal, octal, hexadécimal, quad incomplet) et les noms internes (`localhost`, `.local`, `.internal`, métadonnées cloud) ;
3. résout le nom, puis refuse le lot entier si une adresse est loopback, privée, link-local, multicast, réservée, de documentation, CGNAT, ou une adresse de métadonnées (y compris le WireServer Azure `168.63.129.16`, le préfixe 6to4, Teredo et NAT64) ;
4. ouvre le socket vers l'adresse validée, avec le nom d'origine en SNI et dans l'en-tête `Host` ;
5. borne les délais et ne suit qu'un petit nombre de redirections, chacune revalidée.

Le résolveur DNS des lookups n'est pas choisi par l'appelant. En production il doit être une adresse publique (`DNS_RESOLVERS`).

Le limiteur est une fenêtre glissante. La clé est l'identifiant Clerk s'il est valide, sinon l'adresse du client. Derrière Heroku (`TRUST_PROXY=true`), c'est la dernière valeur de `X-Forwarded-For` qui compte, celle que le routeur ajoute. Les routes `/health`, `/ready` et la documentation ne sont pas limitées. Pour l'IPv6, la clé est le préfixe /64 de l'adresse. Quand un jeton est présent, un compteur par client (`RATE_LIMIT_TOKEN_CHECK`, 240 par fenêtre) s'applique avant toute vérification, et la vérification du jeton s'exécute hors de la boucle d'événements. Les routes sortantes (`/v1/dns`, `/v1/tls`, `/v1/headers`) sont aussi plafonnées en concurrence (`MAX_CONCURRENT_SCANS`, 20, et `MAX_CONCURRENT_SCANS_PER_CLIENT`, 4, par processus) : au-delà, 503 `busy` immédiat.

## Note des en-têtes

Le barème est volontairement lisible dans la réponse (`checks`, `penalties`, `score`, `grade`) : HSTS, CSP, `X-Content-Type-Options`, anti-clickjacking, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP/COEP et attributs de cookies. `Server`, `X-Powered-By` et un CORS `*` retirent des points. A+ commence à 95.

## Observabilité

- Sentry n'est initialisé que si l'hôte du DSN se termine par `.de.sentry.io` ou `.eu.sentry.io`. `send_default_pii` est faux et le corps des requêtes n'est pas envoyé.
- Chaque ligne de journal est un objet JSON avec `timestamp`, `status`, `message`, `service`, `env`, `ddsource`, `http.method`, `http.status_code`, `http.url_details.path` et `duration_ms`. Les URI et les jetons ne sont pas écrits.

## Qualité

100 tests, 83 % de couverture (seuil CI : 80 %). Redis, MongoDB, Clerk et Sentry restent facultatifs en local : sans leurs variables, le limiteur et l'historique restent en mémoire.

```bash
ruff check . && ruff format --check .
bandit -r app -c pyproject.toml
pip-audit -r requirements.txt
pytest
```

GitHub Actions exécute ces contrôles, plus gitleaks et CodeQL. Dependabot surveille pip et les actions.

## Licence

MIT. Copyright Void Lark, 2026.
