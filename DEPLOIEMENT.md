# Déployer le serveur Garmin MCP sur un VPS

Le serveur tourne dans un conteneur Docker sur votre propre machine (VPS), derrière un reverse proxy HTTPS (Caddy dans les exemples). L'image est construite et publiée par GitHub Actions ; le serveur ne fait que la télécharger.

```
push sur main ──▶ GitHub Actions (tests, puis build) ──▶ ghcr.io/ttlesang/garmin-mcp
                                                              │ docker compose pull
Assistant IA ──HTTPS──▶ Caddy ──▶ conteneur garmin-mcp ◀──────┘ ──▶ Garmin Connect
```

- **Le serveur ne connaît pas votre mot de passe Garmin.** Vous vous connectez à Garmin une fois, sur votre ordinateur, et vous ne donnez au serveur que des **tokens**, que Garmin renouvelle.
- **Un mot de passe de serveur** est demandé chaque fois qu'un assistant IA veut se connecter. Sans lui, personne ne peut lire vos données, même en connaissant l'adresse.

---

## Sommaire

1. [Ce qu'il vous faut](#1-ce-quil-vous-faut)
2. [Étape 2 — Vous connecter à Garmin depuis votre ordinateur](#étape-2--vous-connecter-à-garmin-depuis-votre-ordinateur)
3. [Étape 3 — Installer le serveur sur le VPS](#étape-3--installer-le-serveur-sur-le-vps)
4. [Étape 4 — Connecter votre assistant IA](#étape-4--connecter-votre-assistant-ia)
5. [Mettre à jour et revenir en arrière](#mettre-à-jour-et-revenir-en-arrière)
6. [Sécurité](#sécurité)
7. [Options](#options)
8. [Dépannage](#dépannage)
9. [Limites à connaître](#limites-à-connaître)

---

## 1. Ce qu'il vous faut

| | Détail |
|---|---|
| Un **VPS** Linux | Docker et Docker Compose installés, accès SSH |
| Un **reverse proxy HTTPS** | Caddy (ou Traefik, Nginx…) en conteneur sur un réseau Docker partagé, ici `edge` |
| Un **nom de domaine** | Un sous-domaine qui pointe vers le VPS, par ex. `mcp-garmin.example.com` |
| Un **jeton GitHub** en lecture | Seulement si l'image ghcr.io est privée : *fine-grained* ou *classic* avec le droit `read:packages` |
| Votre compte **Garmin Connect** | Pour l'étape 2 |

---

## Étape 2 — Vous connecter à Garmin depuis votre ordinateur

### 2.1 Installer `uv` (outil qui lance le programme de connexion)

**Windows** — ouvrez **PowerShell** (touche Windows, tapez « PowerShell ») et collez :

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

**macOS / Linux** — ouvrez le **Terminal** et collez :

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Puis **fermez et rouvrez** la fenêtre PowerShell / Terminal.

### 2.2 Se connecter à Garmin

Collez cette commande (en remplaçant `ttlesang`) :

```bash
uvx --python 3.12 --from https://github.com/ttlesang/garmin_mcp/archive/refs/heads/main.zip garmin-mcp-auth
```

Le programme vous demande :
- votre **email Garmin** ;
- votre **mot de passe Garmin** (rien ne s'affiche quand vous tapez, c'est normal) ;
- le **code de vérification** reçu par email ou SMS, si la double authentification est activée.

À la fin, vous devez voir `✓ Authentication successful!`.

> Votre mot de passe Garmin n'est **pas** enregistré : seuls des tokens le sont, dans le dossier `.garminconnect` de votre ordinateur.

### 2.3 Récupérer la clé à donner au serveur

```bash
uvx --python 3.12 --from https://github.com/ttlesang/garmin_mcp/archive/refs/heads/main.zip garmin-mcp-auth --export
```

La commande affiche une longue ligne de caractères (elle commence souvent par `eyJ`). **Copiez-la entièrement** : c'est la valeur de `GARMIN_TOKENS_JSON_BASE64` à l'étape 3.

> ⚠️ Cette clé donne accès à votre compte Garmin. Ne la collez nulle part ailleurs que dans le fichier `.env` du serveur, ne l'envoyez à personne.

---

## Étape 3 — Installer le serveur sur le VPS

### 3.1 Récupérer les fichiers de déploiement

Le VPS n'a besoin que de deux fichiers : `docker-compose.yml` et `.env`.

```bash
sudo mkdir -p /srv/garmin-mcp && cd /srv/garmin-mcp
curl -fsSLO https://raw.githubusercontent.com/ttlesang/garmin_mcp/main/docker-compose.yml
curl -fsSL -o .env https://raw.githubusercontent.com/ttlesang/garmin_mcp/main/.env.example
chmod 600 .env
```

### 3.2 Remplir `.env`

```
BASE_URL=https://mcp-garmin.example.com
GARMIN_MCP_ADMIN_PASSWORD=votre-mot-de-passe-de-serveur
GARMIN_TOKENS_JSON_BASE64=la-longue-clé-copiée-à-l'étape-2.3
```

Le mot de passe de serveur doit faire **au moins 12 caractères** et ne pas ressembler à votre mot de passe Garmin. Pour en générer un : `openssl rand -base64 24`.

### 3.3 Brancher le reverse proxy

Le conteneur ne publie aucun port : seul le proxy, sur le réseau `edge`, peut le joindre. Dans le Caddyfile :

```
mcp-garmin.example.com {
    reverse_proxy garmin-mcp:3000
}
```

`FORWARDED_ALLOW_IPS=*` (déjà dans `docker-compose.yml`) laisse le serveur lire la vraie adresse IP du client dans `X-Forwarded-For`, ce qui permet de bloquer un attaquant sans vous bloquer vous. Ne publiez donc **jamais** le port 3000 sur Internet.

### 3.4 Démarrer

```bash
docker network create edge 2>/dev/null || true
# Seulement si l'image est privée :
echo "$GHCR_TOKEN" | docker login ghcr.io -u ttlesang --password-stdin
docker compose pull
docker compose up -d
docker compose logs -f garmin-mcp
```

Les logs doivent afficher :

```
Garmin token store ready at /root/.garminconnect/garmin_tokens.json
Public URL: https://mcp-garmin.example.com  (MCP endpoint: https://mcp-garmin.example.com/sse)
```

Puis `https://mcp-garmin.example.com/health` doit répondre `{"status":"ok"}`.

---

## Étape 4 — Connecter votre assistant IA

Votre assistant doit accepter les **serveurs MCP distants** (connexion par URL, avec authentification OAuth). Selon l'application, l'option s'appelle *Connecteurs*, *Intégrations*, *Outils* ou *Serveurs MCP*, en général dans les paramètres.

1. Dans les paramètres de votre assistant, ajoutez un **connecteur / serveur MCP personnalisé**.
2. **Nom** : `Garmin` — **URL** : `https://mcp-garmin.example.com/sse` (n'oubliez pas le `/sse` à la fin).
3. Lancez la connexion. Une page **« Autoriser l'accès à vos données Garmin »** s'ouvre dans le navigateur.
4. Vérifiez que l'adresse dans la barre du navigateur est bien **la vôtre**, saisissez votre **mot de passe de serveur**, puis **Autoriser**.

Testez en demandant à votre assistant : *« Quelles sont mes 3 dernières activités Garmin ? »*

Vous pouvez connecter plusieurs assistants au même serveur : chacun passera par la même page de mot de passe.

> Les menus des assistants évoluent : si un intitulé diffère légèrement, cherchez l'option la plus proche.

---

## Mettre à jour et revenir en arrière

Chaque push sur `main` lance les tests puis publie deux étiquettes d'image : `latest` et `sha-<commit>`. Pour déployer la dernière version :

```bash
cd /srv/garmin-mcp
docker compose pull && docker compose up -d
```

Le volume `garmin_mcp_tokens` garde les tokens Garmin et les connexions des assistants : rien n'est à refaire.

Pour revenir à une version précise, notez l'étiquette dans l'onglet **Packages** du dépôt GitHub, puis :

```bash
GARMIN_MCP_IMAGE=ghcr.io/ttlesang/garmin-mcp:sha-<commit> docker compose up -d
```

---

## Sécurité

- **Un serveur = un compte Garmin.** Quiconque a le mot de passe de serveur peut lire et modifier vos données Garmin.
- **Ne saisissez le mot de passe de serveur que sur la page de votre propre domaine.**
- **Après 5 mots de passe faux depuis une même adresse IP**, cette adresse est bloquée 15 minutes.
- **Si le mot de passe de serveur a fuité** : changez `GARMIN_MCP_ADMIN_PASSWORD` dans `.env` et faites `docker compose up -d`. Les assistants déjà connectés le restent jusqu'à expiration de leur accès ; pour les déconnecter tout de suite, supprimez `oauth_tokens.json` du volume (`docker compose exec garmin-mcp rm /root/.garminconnect/oauth_tokens.json`), redémarrez, puis reconnectez vos assistants.
- **Si la clé `GARMIN_TOKENS_JSON_BASE64` a fuité** : changez votre mot de passe Garmin, refaites l'étape 2 avec `--force-reauth` et mettez la nouvelle clé dans `.env`.
- **Pour limiter les risques**, activez le mode lecture seule (ci-dessous).

---

## Options

À ajouter dans `.env`, puis `docker compose up -d` :

| Variable | Effet |
|---|---|
| `GARMIN_MCP_READ_ONLY=true` | L'IA peut lire vos données mais ne peut rien créer, modifier ni supprimer. |
| `GARMIN_DISABLED_TOOLS=delete_workouts,delete_weigh_ins` | Désactive des outils précis (liste séparée par des virgules). |
| `GARMIN_ENABLED_TOOLS=get_activities,get_sleep_data` | N'active **que** ces outils. |
| `GARMIN_TZ=Europe/Paris` | Fuseau utilisé pour les pesées et la tension saisies sans fuseau (sinon UTC). |
| `GARMIN_TOOL_PROFILE=minimal` | N'expose qu'un sous-ensemble d'outils prédéfini (voir `src/garmin_mcp/tool_profiles.py`), pour alléger le contexte de l'assistant. |

---

## Dépannage

| Symptôme | Cause probable et solution |
|---|---|
| Le conteneur redémarre en boucle, logs : `GARMIN_MCP_ADMIN_PASSWORD must be set` | Variable manquante ou mot de passe de moins de 12 caractères. |
| Logs : `ERROR: no Garmin login configured` | `GARMIN_TOKENS_JSON_BASE64` manquante ou vide. |
| `docker compose pull` : `denied` ou `unauthorized` | L'image est privée : faites le `docker login ghcr.io` de l'étape 3.4. |
| `/health` ne répond pas | Vérifiez le Caddyfile, que le conteneur est sur le réseau `edge` (`docker network inspect edge`) et qu'il est `healthy` (`docker ps`). |
| L'assistant affiche une erreur à la connexion | Vérifiez que l'URL se termine par **`/sse`** et que `BASE_URL` est exactement l'adresse publique. |
| « Mot de passe incorrect » | C'est le **mot de passe de serveur**, pas celui de Garmin. |
| « Trop de tentatives échouées » | Attendez 15 minutes. |
| Les outils répondent `Garmin authentication expired` | Refaites l'étape 2 avec `--force-reauth`, mettez la nouvelle clé dans `.env`, puis `docker compose up -d` : une nouvelle valeur remplace les anciens tokens. |
| `Too many requests` / `429` à l'étape 2 | Garmin limite les tentatives : attendez 15 à 30 minutes. |

---

## Limites à connaître

- **API non officielle.** Ce projet utilise la bibliothèque communautaire [python-garminconnect](https://github.com/cyberjunky/python-garminconnect), qui imite l'application Garmin. Garmin peut la casser du jour au lendemain ; un correctif arrive alors en général via une mise à jour (voir *Mettre à jour*).
- **Données de santé.** Votre serveur transmet vos données (sommeil, fréquence cardiaque, poids…) à l'assistant IA que vous connectez, et donc à son éditeur. Ne connectez que des applications de confiance.
- **Un seul conteneur à la fois.** Les sessions MCP et le verrouillage du mot de passe vivent en mémoire : ne lancez pas plusieurs réplicas.
