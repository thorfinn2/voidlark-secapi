# Politique de sécurité

Projet : Void Lark API. Contact public : Void Lark.

## Signaler une vulnérabilité

Ouvrez un avis de sécurité privé GitHub sur ce dépôt (onglet « Security », « Report a vulnerability » ; le propriétaire doit avoir activé « Private vulnerability reporting », ce que GitHub ne propose que pour un dépôt public). À défaut, ou tant que le dépôt est privé, <https://voidlark.me/.well-known/security.txt> (contact par le profil GitHub, sans donnée sensible). Décrivez le scénario, la version et, si possible, une requête qui le reproduit sans viser un tiers.

Ne publiez pas d'exploit fonctionnel dans une issue publique. Un accusé de réception est l'objectif sous quatre jours, une évaluation sous deux semaines. Ces délais sont un objectif de maintenance, pas un engagement contractuel.

An English summary: report vulnerabilities through GitHub private security advisories. Please do not open a public issue containing an exploit.

## Versions

| Version | Correctifs |
| --- | --- |
| 0.1.x | Recevra les correctifs de sécurité tant que la branche `main` suit cette série. |

## Périmètre

Le périmètre est le code de cette API : validation des entrées, contrôle SSRF, vérification JWT, limiteur, en-têtes de réponse, journalisation et gestion des secrets.

Hors périmètre : le comportement des sites qu'un utilisateur choisit d'interroger, les faiblesses d'un navigateur face à un en-tête que l'audit se contente de noter, et l'usage de l'API pour examiner un hôte sans y être autorisé. L'appelant est responsable de la légalité de ses cibles.

## Ce que l'API refuse de faire

Pas de scan de ports, pas de charge utile, pas d'exploitation. Les seules connexions sortantes sont un lookup DNS vers des résolveurs fixés par l'opérateur, une poignée TCP vers une adresse déjà jugée publique, et les appels de configuration (JWKS, Redis, MongoDB, Sentry).

## Contrôle SSRF

Une cible est un nom ou une URL. L'API refuse les schémas autres que HTTP(S), les identifiants dans l'URL, les ports hors liste, les littéraux obfusqués et les noms réservés aux réseaux internes. Après résolution, **toutes** les adresses du lot sont contrôlées : loopback, privées, link-local, multicast, réservées, documentation, CGNAT, métadonnées cloud, 6to4, Teredo et NAT64. Si une seule adresse est refusée, aucune connexion n'est ouverte. La connexion suivante utilise l'adresse retenue, pas une seconde résolution, et chaque redirection repasse par le même contrôle. Les délais et le nombre de sauts sont bornés. Le corps de la réponse HTTP n'est pas interprété : seuls les en-têtes, plafonnés, sont lus.

## Authentification et débit

Les JWT Clerk sont vérifiés en RS256 à partir de la JWKS. `none` et les autres algorithmes sont rejetés. L'historique n'est lisible que par le sujet (`sub`) du jeton. En production, l'absence de `REDIS_URL` ou une panne Redis répond 503 : le service ne bascule pas sur un mode illimité. Le repli mémoire existe pour le développement et les tests, dans le processus seulement.

Le limiteur passe **avant** la vérification d'un jeton : chaque client (adresse, regroupée par /64 pour l'IPv6) dispose d'un nombre borné de tentatives de jeton par fenêtre (`RATE_LIMIT_TOKEN_CHECK`), et la vérification s'exécute hors de la boucle d'événements. Un flot de jetons invalides ne coûte donc ni accès à la JWKS ni blocage du service.

## Abus et disponibilité

- Les routes qui ouvrent une connexion sortante (`/v1/dns`, `/v1/tls`, `/v1/headers`) sont plafonnées en concurrence, au total (`MAX_CONCURRENT_SCANS`) et par client (`MAX_CONCURRENT_SCANS_PER_CLIENT`). Au-delà, la réponse est immédiate : 503 `busy` avec `Retry-After`. Il n'y a pas de file d'attente. Le plafond vaut par processus : avec plusieurs workers, le total réel est le produit.
- Aucun plafond par cible n'existe : un attaquant distribué peut encore solliciter un même site tiers dans la limite du débit global. Si ce risque compte, ajouter un compteur par hôte cible.
- `/docs`, `/redoc` et `/openapi.json` sont désactivés quand `ENVIRONMENT=production` (réactivables avec `ENABLE_DOCS=true`).

## Secrets

Aucun secret n'est commité. Doppler ou les config vars Heroku injectent `REDIS_URL`, `MONGODB_URI`, `SENTRY_DSN` et la configuration Clerk. Le secret d'API Clerk n'est pas nécessaire et ne doit pas être déployé. Les journaux ne reprennent ni ces URI, ni l'en-tête `Authorization`.

## Déploiement Heroku et Redis

L'add-on Key-Value Mini impose TLS avec un certificat auto-signé. `REDIS_SSL_CERT_REQS=none` désactive la vérification de ce certificat, pas le chiffrement. Ce réglage ne doit pas être recopié vers un Redis dont le certificat est public et valide.

## Hébergement et adresse du client

La version décrite ici est prévue pour Heroku (dyno Eco, accès public). Un déploiement limité au tailnet est une alternative à l'étude : il suppose un hôte du tailnet, une écoute sur `127.0.0.1` derrière `tailscale serve`, et de vérifier quel en-tête transmet l'adresse du client avant de régler `TRUST_PROXY`. Sur Heroku, le routeur ajoute l'adresse réelle en fin de `X-Forwarded-For` : l'API utilise la **dernière** valeur, les précédentes étant fournies par le client. Le filtre SSRF refuse déjà le préfixe CGNAT du tailnet (`100.64.0.0/10`).

## Dépendances

Dependabot suit pip et GitHub Actions. La CI exécute `pip-audit`, `bandit`, `gitleaks` et CodeQL.
