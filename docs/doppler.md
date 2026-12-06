# Configuration Doppler

Toute la configuration de l'API vient des variables d'environnement. Doppler est le moyen prévu pour les injecter en local et vers Heroku. Aucun secret n'est écrit dans le dépôt : `.env` est ignoré, `.env.example` ne contient que des valeurs vides ou locales.

`doppler.yaml` à la racine sélectionne le projet `voidlark-api` et la config `dev` :

```yaml
setup:
  - project: voidlark-api
    config: dev
    path: .
```

## Mise en place

1. Créer un projet Doppler nommé `voidlark-api`.
2. Créer trois configs : `dev`, `stg`, `prd`. `dev` sert au poste de travail, `prd` alimente le dyno de production.
3. Installer la CLI Doppler, puis à la racine du dépôt :

```bash
doppler login
doppler setup
doppler secrets
doppler run -- uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header --no-access-log
```

`doppler setup` reprend `doppler.yaml`. On peut viser une autre config avec `doppler setup --config prd`.

Pour Heroku, brancher l'intégration Doppler du projet sur l'application et synchroniser la config `prd`. Doppler écrit alors les config vars. Ne pas recopier les secrets dans `app.json` : ce fichier ne contient que des valeurs non secrètes et des descriptions.

## Variables

| Variable | Obligatoire | Défaut | Rôle |
| --- | --- | --- | --- |
| `ENVIRONMENT` | non | `development` | `development`, `test` ou `production` |
| `LOG_LEVEL` | non | `INFO` | Niveau du logger `voidlark` |
| `LOG_FORMAT` | non | `json` | `json` (Datadog) ou `console` |
| `SERVICE_NAME` | non | `voidlark-api` | Champ `service` des journaux |
| `SENTRY_DSN` | non | vide | DSN d'une organisation Sentry **UE** |
| `SENTRY_TRACES_SAMPLE_RATE` | non | `0.1` | Entre 0 et 1 |
| `SENTRY_ENVIRONMENT` | non | valeur de `ENVIRONMENT` | Environnement envoyé à Sentry |
| `REDIS_URL` | en production | vide | URL Heroku Key-Value Mini, schéma `rediss://` |
| `REDIS_SSL_CERT_REQS` | non | `required` | `none` seulement pour le certificat auto-signé Heroku |
| `MONGODB_URI` | pour l'historique en production | vide | URI Atlas M0 |
| `MONGODB_DB` | non | `voidlark` | Base des analyses |
| `CLERK_ISSUER` | pour l'historique | vide | URL `https` de l'instance Clerk |
| `CLERK_JWKS_URL` | non | `{issuer}/.well-known/jwks.json` | Document JWKS |
| `CLERK_AUDIENCE` | non | vide | Active la vérification de `aud` si renseigné |
| `CLERK_AUTHORIZED_PARTIES` | non | vide | Valeurs `azp` acceptées, séparées par des virgules |
| `RATE_LIMIT_PUBLIC` | non | `60` | Plafond anonyme par fenêtre, routes légères |
| `RATE_LIMIT_SCAN` | non | `20` | Plafond anonyme pour DNS, TLS et en-têtes |
| `RATE_LIMIT_AUTH` | non | `120` | Plafond d'un jeton valide |
| `RATE_LIMIT_WINDOW_SECONDS` | non | `60` | Largeur de la fenêtre glissante |
| `DNS_RESOLVERS` | non | résolveurs publics | Au plus quatre IP. Publiques en production |
| `DNS_TIMEOUT_SECONDS` | non | `3` | Délai DNS |
| `HTTP_CONNECT_TIMEOUT_SECONDS` | non | `5` | Connexion et poignée TLS |
| `HTTP_READ_TIMEOUT_SECONDS` | non | `5` | Lecture des en-têtes |
| `HTTP_MAX_REDIRECTS` | non | `3` | Redirections HTTP suivies |
| `HTTP_MAX_HEADER_BYTES` | non | `16384` | Taille max des en-têtes de réponse |
| `MAX_BODY_BYTES` | non | `16384` | Taille max du corps de requête |
| `TRUST_PROXY` | non | `false` | `true` sur Heroku |
| `CORS_ORIGINS` | non | vide | Origines exactes, séparées par des virgules |

Le secret d'API Clerk (`sk_...`) ne fait pas partie de cette liste. L'API ne vérifie que la signature via la JWKS.

## Sentry UE

Créer le projet dans une organisation Sentry dont la région est l'Union européenne. Le DSN doit pointer vers un hôte `*.ingest.de.sentry.io` (région de Francfort) ou `*.ingest.eu.sentry.io`. Un DSN américain est ignoré au démarrage et un message d'erreur est journalisé : aucun événement n'est envoyé.

## Développement sans Doppler

Copier `.env.example` vers `.env`. Les valeurs vides désactivent Redis, MongoDB, Clerk et Sentry. Ne pas commiter `.env`.
