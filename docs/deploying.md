# Deploying applications

AmbiDeploy deploys four kinds of application source. Choose one when you
create the application. You cannot change it afterwards.

| Source | Use it for | Built where |
|---|---|---|
| Docker image | Images from Docker Hub, GHCR, GitLab or any registry, including images your CI builds | Nowhere: the image is pulled |
| Git repository | A repository with a Dockerfile | On your server, with BuildKit |
| Dockerfile | A small Dockerfile pasted into the dashboard | On your server |
| Docker Compose | Several services, from a repository or a pasted file | On your server, with `docker compose` |

Every source gets the same environment variables, domains, HTTPS, health
checks and deployment history. Image, Git and Dockerfile applications also
get replicas, volumes and zero-downtime redeploys.

## Docker images

**Applications → New application → Docker image.** Enter the image, for
example `ghcr.io/acme/api:1.4.2`, and the port it listens on.

For a private image, first add a login under **Registries → Add registry
login**:

| Registry | Server | Password |
|---|---|---|
| GitHub Container Registry | `ghcr.io` | a token with `read:packages` |
| GitLab Container Registry | `registry.gitlab.com` | a deploy token with `read_registry` |
| Docker Hub | `docker.io` | an access token |

Then choose that login in the application's **Registry credentials**
setting. Passwords are stored encrypted and never shown again.

Each deployment records the image digest. A rollback redeploys that exact
digest even if the tag has moved since.

## Git repositories

**Applications → New application → Git repository.**

- **Repository URL**: `https://github.com/acme/web.git`, or for SSH
  `git@github.com:acme/web.git`.
- **Branch**: leave it empty to use the repository's default branch.
- **Dockerfile** and **build context**: paths inside the repository.
  Defaults: `Dockerfile` and `.`.
- **Build arguments**: `KEY=VALUE`, one per line. Build arguments end up in
  the image's history, so do not put secrets in them. Use environment
  variables for secrets: they are given to the container at runtime.

Private repositories need a credential under **Registries → Add Git
credential**:

- **Access token.**
  - GitHub: a fine-grained token with *Contents: read*. The username can stay
    empty.
  - GitLab: a project access token with `read_repository`.
- **SSH deploy key.** Paste an unencrypted private key. Add the public key
  as a read-only deploy key in the repository settings. Host keys for
  github.com and gitlab.com are built in. For any other Git server, paste
  its `known_hosts` line (`ssh-keyscan git.example.com`) with the key.
  AmbiDeploy never accepts an unknown host key.

Builds run on your server and use its CPU, memory and disk. On small
servers, prefer building images in CI ([below](#prebuilt-images-from-github-actions)).
The worker keeps the images of the last five successful deployments for
rollbacks and removes older builds automatically.

### Deploy on push

Every Git application has a webhook secret. Open the application in the
dashboard to see the webhook URLs and the secret.

**GitHub:** repository **Settings → Webhooks → Add webhook**:

- Payload URL: the *GitHub URL* shown in the dashboard
- Content type: `application/json`
- Secret: the secret shown in the dashboard
- Events: *Just the push event*

**GitLab:** project **Settings → Webhooks**:

- URL: the *GitLab URL*
- Secret token: the secret
- Trigger: *Push events*

A push to the application's branch starts a deployment of exactly the
pushed commit. Pushes to other branches are ignored. To turn automatic
deployment off, clear **Deploy automatically on push** in the application's
configuration. **Generate new secret** replaces the secret. The old secret
stops working immediately.

GitHub and GitLab must be able to reach your server. Install with
`--domain deploy.example.com` (or set `core.public_domain` in the config).
The domain's DNS must point at the server. The proxy then serves
`https://deploy.example.com/api/v1/webhooks/...` with an automatic
certificate. The dashboard itself stays private unless you set
`core.public_dashboard = true`.

## Docker Compose

**Applications → New application → Docker Compose.** Either give a
repository and the path of the Compose file in it, or paste a Compose file.
A pasted file can only use images, because there is nothing to build from.

**Service that gets the domains** names the service the application's
domains route to. **Internal port** is the port that service listens on.

Other services are reachable by their service name from inside the stack.
For example, a `db` service is at `db:5432`. They are not reachable from the
Internet.

AmbiDeploy treats Compose files as untrusted and accepts a safe subset:

- **Allowed:** `image`, `build` (inside the repository), `command`,
  `environment`, `env_file` (inside the repository), `expose`, named
  `volumes`, `depends_on`, `healthcheck`, `restart`, `labels`, resource
  limits and similar per-service settings.
- **Networks:** plain `networks` (local `bridge` networks, and a service's
  list of them) are accepted, but every service joins one private project
  network instead. Services on different networks in your file can then
  reach each other. Network `aliases` are kept, so `api.internal` still
  resolves. Network `external`, `name`, other drivers, `ipam` and fixed IP
  addresses are refused.
- **Refused, with an explanation:**
  - `ports`: publishes on the host. Use a domain instead.
  - Bind mounts and host paths: use named volumes.
  - `privileged`, `cap_add`, `devices`, host namespaces (`network_mode`,
    `pid`, `ipc`).
  - `container_name`, `links` (use the service name), and external or named volumes.
  - File-based `secrets` and `configs`: use environment variables.

The application's environment variables are added to every service. A value
set in the Compose file itself takes precedence.

`${NAME}` variables in the Compose file are substituted as Docker Compose
does: from the application's environment variables, then from the `.env`
file next to the Compose file in the repository. `${NAME:-default}`,
`${NAME-default}`, `${NAME:?message}`, `${NAME:+value}` and `$$` (a literal
`$`) work. A variable without a value becomes empty, and if that makes the
file invalid (for example `image: ${IMAGE_NAME}:${IMAGE_TAG}`), the
deployment log names the missing variables. The checks above run on the
substituted values.

Redeploys run `docker compose up`, which recreates only the services whose
configuration changed. A service such as a database keeps running and keeps
its data across redeploys. **Compose deployments are not zero-downtime:**
the routed service restarts when it changes. Named volumes are kept when you
delete the application.

## Pasted Dockerfiles

For a tiny image such as a static site or a wrapper around a public image,
paste the Dockerfile. It is built with an empty context, so `COPY` has
nothing to copy. Use `FROM`, `RUN` and `ADD <url>`.

## Persistent storage

On an image, Git or Dockerfile application, **Persistent storage → Add
volume** mounts a named Docker volume, for example `data` at `/data`.

- Volumes survive redeploys and application deletion.
- During a zero-downtime switch, the old and new containers both have the
  volume mounted until the old one is drained. Applications that cannot share
  their data directory between two running copies (for example SQLite
  without WAL, or most databases) should run one replica and accept a short
  overlap, or use a Compose application.

## Prebuilt images from GitHub Actions

Building in CI keeps your server's resources for running applications.

1. Create an **image** application pointing at your GHCR image, for example
   `ghcr.io/acme/api:main`, with a registry login for `ghcr.io`.
2. Open the application. Under **Webhooks**, copy the *Deploy URL*, and use
   **Generate new secret** to get a secret.
3. Add the secret to the repository's Actions secrets as
   `AMBIDEPLOY_WEBHOOK_SECRET`, and the URL as `AMBIDEPLOY_DEPLOY_URL`.
4. Add this workflow:

```yaml
name: build-and-deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
  packages: write
jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - id: build
        uses: docker/build-push-action@v6
        with:
          push: true
          tags: ghcr.io/${{ github.repository }}:main
      - name: Deploy the pushed digest
        env:
          SECRET: ${{ secrets.AMBIDEPLOY_WEBHOOK_SECRET }}
          URL: ${{ secrets.AMBIDEPLOY_DEPLOY_URL }}
          IMAGE: ghcr.io/${{ github.repository }}@${{ steps.build.outputs.digest }}
        run: |
          ts=$(date +%s)
          body=$(printf '{"image":"%s"}' "${IMAGE,,}")
          sig=$(printf '%s.%s' "$ts" "$body" | openssl dgst -sha256 -hmac "$SECRET" -hex | sed 's/^.* //')
          curl --fail-with-body -sS -X POST "$URL" \
            -H 'content-type: application/json' \
            -H "x-ambideploy-timestamp: $ts" \
            -H "x-ambideploy-signature: sha256=$sig" \
            -d "$body"
```

The deploy hook checks the following:

- The signature must match, computed over `<timestamp>.<body>` with the
  application's secret.
- The timestamp must be within 5 minutes of the server's clock.
- Each request is accepted only once.
- The image must come from the same repository as the application's
  configured image. A leaked secret can redeploy your own image, but cannot
  deploy someone else's.

The server pulls the image by digest, starts it next to the running version,
checks its health, and switches traffic. Nothing is cloned or built on the
server.

The same hook redeploys a Git application when the body is
`{"commit": "<sha>"}`, or `{}` for the latest commit on the branch.
