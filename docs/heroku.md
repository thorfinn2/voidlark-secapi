# Déploiement Heroku

Cible : un dyno **Eco**, nom d'hôte prévu `api.voidlark.me`. Ce dépôt est déployable ; le déploiement lui-même n'est pas lancé d'ici.

Le buildpack Python officiel lit `.python-version` (`3.12`, dernier correctif de cette série). Le fichier `runtime.txt` est déprécié par Heroku et primerait sur `.python-version` s'il était présent : il n'est donc pas utilisé.

## Manifeste

`app.json` décrit :

- la stack `heroku-24` ;
- un processus web de taille `eco` ;
- l'add-on **Heroku Key-Value Mini** (`heroku-redis:mini`), attaché sous le nom par défaut `REDIS`, qui fournit `REDIS_URL` ;
- les variables non secrètes (`ENVIRONMENT=production`, `TRUST_PROXY=true`, `LOG_FORMAT=json`, `REDIS_SSL_CERT_REQS=none`).

`Procfile` :

```
web: uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --no-server-header --no-access-log
```

L'écoute sur toutes les interfaces est exigée par le routeur Heroku. Elle n'est pas dans le code Python. `--no-access-log` laisse les journaux JSON de l'application comme seule trace d'accès. `--proxy-headers` n'est pas activé : Uvicorn prendrait la première adresse de `X-Forwarded-For`, que le client peut forger. Avec `TRUST_PROXY=true`, l'API utilise la **dernière** adresse, celle que Heroku ajoute.

## Ordre de mise en service

1. Créer l'application sur la stack `heroku-24` et lui ajouter le dyno Eco.
2. Provisionner Key-Value Mini : `heroku addons:create heroku-redis:mini`. Toutes les offres exigent TLS ; l'URL est en `rediss://`. Le certificat est auto-signé, d'où `REDIS_SSL_CERT_REQS=none` (chiffrement conservé, vérification du certificat désactivée, conformément à la documentation Heroku).
3. Créer un cluster MongoDB Atlas **M0**, un utilisateur limité au rôle `readWrite` sur la base `voidlark`, et renseigner `MONGODB_URI`. Un dyno Eco n'a pas d'adresse de sortie fixe : le contrôle d'accès réseau Atlas doit couvrir les sorties du dyno. Pour un usage au-delà d'un portfolio, préférer une sortie fixe plutôt que d'élargir durablement la liste d'accès.
4. Créer l'instance Clerk et renseigner `CLERK_ISSUER`. La JWKS est dérivée de l'émetteur si `CLERK_JWKS_URL` est vide. `CLERK_AUTHORIZED_PARTIES` reçoit les origines autorisées à présenter un jeton, par exemple `https://voidlark.me`.
5. Créer le projet Sentry dans une organisation UE et coller le DSN. Un hôte hors UE est refusé par l'application.
6. Synchroniser la config Doppler `prd` vers les config vars, ou les saisir dans le tableau Heroku. Ne pas les commiter.
7. Ajouter le domaine `api.voidlark.me`, faire pointer le DNS vers l'application et activer le certificat géré par Heroku.
8. Déployer la branche voulue avec le remote Git Heroku ou l'intégration GitHub. Vérifier `GET /health` (200) puis `GET /ready`.

`/ready` répond 503 si Redis est absent ou en panne, ou si MongoDB est configuré mais injoignable. `/health` ne dépend d'aucun service externe : un 200 signifie seulement que le processus répond.

## Ce qui n'est pas un add-on Heroku

MongoDB Atlas, Clerk et Sentry restent hors de la plateforme. Leurs secrets arrivent par Doppler ou par les config vars. Le secret d'API Clerk ne doit pas être installé : il ne sert pas à vérifier les JWT.

## Journaux Datadog

Les lignes sur stdout sont du JSON. Un agent ou un drain Heroku vers Datadog peut les parser tels quels : `status` porte le niveau, `service` le nom du service, `ddsource` vaut `python`. Le champ `duration_ms` est en millisecondes. Aucun traceur Datadog n'est embarqué ; la corrélation de traces se fait côté plateforme si un agent est ajouté plus tard.
