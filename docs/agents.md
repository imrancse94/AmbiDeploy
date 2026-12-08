# Remote agents

An agent runs on a second Linux server and reports its health to your
AmbiDeploy server.

**What works:** enrollment, heartbeats, certificate renewal, and deploying
**image applications** to the server. **Not yet:** domains or a proxy on the
remote server, Git, Dockerfile or Compose applications, databases, live logs,
the terminal, and monitoring of remote containers.

## 1. Turn on the agent listener

The listener is off by default. On the AmbiDeploy server, add to
`/opt/ambideploy/config/ambideploy.toml`:

```toml
[agents]
listen = "0.0.0.0:9443"
host = "deploy.example.com"   # name or IP the agents use to reach this server
```

Then run `sudo ambideploy restart`. With Docker Compose, set
`AMBIDEPLOY_AGENTS_LISTEN=0.0.0.0:9443` and
`AMBIDEPLOY_AGENTS_HOST=deploy.example.com` in `.env` and run
`docker compose up -d`.

Open the port in your firewall, for the agents' addresses only if you can.

## 2. Add the server

In the dashboard, open **Servers**, enter a name and create a join code. Only
an owner or administrator who is signed in can do this (not an API token).
The code works once and expires after 15 minutes.

## 3. Join and run

Copy the `ambideploy` binary to `/usr/local/bin` on the new server, then:

```bash
sudo ambideploy agent join ambi-join.…
sudo ambideploy agent run --docker
```

Without `--docker` the agent only reports health. With it, the server needs
Docker Engine, and your AmbiDeploy server can start containers there. Treat
that as root access to the remote server.

To keep the code out of the process list, pass it in
`AMBIDEPLOY_JOIN_CODE` instead of as an argument.

To run it as a service, create `/etc/systemd/system/ambideploy-agent.service`
(the installer does not create this unit):

```ini
[Unit]
Description=AmbiDeploy agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/ambideploy agent run --docker
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/ambideploy/agent
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ambideploy-agent
```

A server shows **online** if it sent a heartbeat in the last 90 seconds.

## Deploying to a server

An owner or administrator creates an image application and picks the server
under **Runs on** (API: `server_id`). The server cannot be changed later.
Deploy and roll back as usual: the new containers are health checked on that
server before the old ones are drained and removed.

- Domains are refused for these applications, so nothing routes to them.
  No ports are published.
- The application cannot reach databases on your AmbiDeploy server.
- The server receives the application's environment variables and registry
  password.
- Volumes are created on the remote server and are not backed up.
- Remove its applications before removing a server. If the server is gone for
  good, an administrator can still delete them; any containers stay on it.
- If the agent restarts during a deployment, that deployment fails; run it
  again.

## Security

- The agent accepts only these operations: Docker version, image pull,
  container run, list, inspect, logs, stop, remove and health probe. It
  refuses builds, Compose, databases and shells.

- The agent only connects out. It opens no port on the remote server.
- The join code carries this server's private CA certificate. The agent
  trusts that CA only, so it verifies the server before sending the token.
- The agent generates its own key; only a signing request leaves the server.
  The key is stored in `/opt/ambideploy/agent/identity.pem`, mode 0600.
- Client certificates last one year and are renewed 60 days before expiry.
- **Remove** on the Servers page revokes the certificate immediately.
- To join again, delete `/opt/ambideploy/agent` on the remote server and
  create a new server entry.
- An agent that is offline past its certificate's expiry must join again.

## API

`GET /api/v1/servers`, `POST /api/v1/servers`,
`DELETE /api/v1/servers/{id}`. See [api.md](api.md).
