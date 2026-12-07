# Reverse proxy: routing settings and limits

The AmbiDeploy proxy (Cloudflare Pingora) serves every domain you add to an
application. This page covers the settings that protect those domains:

- maintenance mode
- request rate limits
- IP allow and deny rules
- header rules
- proxy-wide connection and request limits
- custom error pages

Routing itself (hosts, paths, HTTPS, load balancing) is described in
[ARCHITECTURE.md](../ARCHITECTURE.md#routing).

## Per-domain settings

Open **Domains**, select a domain, and use **Settings**. Or use the API:

```bash
curl -X PATCH https://deploy.example.com/api/v1/domains/<id> \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "maintenance": false,
    "priority": 0,
    "max_body_bytes": 10485760,
    "policy": {
      "rate_limit": {"requests_per_second": 20, "burst": 40},
      "ip_allow": ["203.0.113.0/24"],
      "ip_deny": ["203.0.113.66"],
      "request_headers": {"set": [{"name": "X-Tenant", "value": "shop"}], "remove": ["X-Debug"]},
      "response_headers": {"set": [{"name": "Strict-Transport-Security", "value": "max-age=31536000"}], "remove": ["X-Powered-By"]}
    }
  }'
```

Every field is optional:

- An omitted field keeps its current value.
- `policy`, when given, replaces the whole policy.
- `max_body_bytes: 0` returns to the proxy default.

The request needs the `developer` or `admin` role. The settings are validated
before anything is stored. If validation fails, the API returns 400 and the
running routes do not change.

| Setting | Effect |
|---|---|
| `maintenance` | Every request gets 503 with the maintenance page. ACME HTTP-01 challenges are still answered. |
| `websocket_enabled` | When off, WebSocket upgrade requests get 403. |
| `priority` | Between -1000 and 1000. When two routes match the same host, the higher priority is tried first. |
| `max_body_bytes` | Request body limit, at most 16 GiB. Larger bodies get 413. |
| `policy.rate_limit` | Token bucket per client: `requests_per_second` sustained, `burst` at once, each between 1 and 100000. Over the limit, the client gets 429 with `Retry-After`. In the dashboard, an empty burst means twice the rate. |
| `policy.ip_allow` | When non-empty, only these networks are served. Others get 403. |
| `policy.ip_deny` | These networks get 403. The deny list is checked before the allow list. |
| `policy.request_headers` | Headers set on, or removed from, the request sent to the application. |
| `policy.response_headers` | Headers set on, or removed from, the application's response. |

Notes:

- **IP rules** take IPv4 and IPv6 addresses or CIDR networks, up to 256 per
  list. They are stored in CIDR form: `10.1.2.3/8` becomes `10.0.0.0/8`.
  IPv4-mapped IPv6 clients match IPv4 rules.
- **Rate limits are per route and per client.** IPv6 clients are counted
  per /64, because one host usually owns a whole /64. A route without a rate
  limit uses `proxy.rate_limit` from the configuration file, if it is set.
- **Header rules:**
  - Up to 32 rules per direction.
  - Values must be printable ASCII, at most 2048 bytes.
  - Names are stored in lowercase.
  - The proxy manages some headers itself, so rules cannot set or remove
    them. On both sides: `Connection`, `Content-Length`,
    `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Keep-Alive`, `Expect`
    and the `Proxy-*` headers. On requests, also: `Host`, `Forwarded`,
    `X-Forwarded-*` and `X-Real-IP`.
  - This keeps a route setting from undoing the proxy's request-smuggling
    defences or its client address sanitization.
  - Response rules apply only to responses from the application, not to the
    proxy's own error pages.

## Proxy-wide limits

These go in the `[proxy]` section of `/opt/ambideploy/config/ambideploy.toml`.
Restart the proxy after changing them (`ambideploy restart`).

```toml
[proxy]
# Closed on accept, before TLS. IPs or CIDRs.
deny_ips = ["198.51.100.0/24"]
# New connections per client address (IPv6 per /64). Trusted proxies are exempt.
connection_rate = { requests_per_second = 50, burst = 100 }   # default
# In-flight requests per client address; 0 disables.
max_requests_per_ip = 256                                     # default
# Default per-client request rate for routes without their own.
rate_limit = { requests_per_second = 50, burst = 100 }        # default: none
# Per read of a request body, and per write of a response (seconds).
client_read_timeout_secs = 30                                 # default
client_write_timeout_secs = 60                                # default
# Peers whose X-Forwarded-For is believed (a CDN or load balancer).
trusted_proxies = ["173.245.48.0/20"]
# Custom error pages, see below.
error_pages_dir = "/opt/ambideploy/config/error-pages"
```

Invalid networks or limits stop the service from starting, with a message
naming the setting.

How each limit works:

- **Connection limits** run when a connection is accepted, before any TLS
  work. A refused connection is closed without a response.
- **In-flight limit.** A request over `max_requests_per_ip` gets 429.
- **Request rates** count requests on keep-alive connections too.
- **Client address.**
  - Limits and IP rules use the TCP peer address.
  - When the peer is in `trusted_proxies`, they use the right-most
    `X-Forwarded-For` entry that is not itself a trusted proxy. Entries to
    its left are written by the client and are ignored.
  - Behind a CDN, list the CDN's ranges in `trusted_proxies`. Otherwise
    every visitor looks like the CDN, and limits apply to all of them
    together.
- **WebSocket connections** have no client read timeout after the upgrade.
  Idle sockets would otherwise be closed. The upstream timeouts still apply.

### Docker Compose installations

On Linux, Docker keeps the client's IPv4 source address on published ports.
Some setups hide it, and then every client appears as the Docker gateway
address and the per-client limits apply to all traffic together:

- Docker Desktop
- Docker's userland proxy
- IPv6 without `ip6tables`

In those setups, set these environment variables on the `proxy` service:

| Variable | Example | Overrides |
|---|---|---|
| `AMBIDEPLOY_PROXY_CONNECTION_RATE` | `off`, `50`, `50/100` | `connection_rate` |
| `AMBIDEPLOY_PROXY_MAX_REQUESTS_PER_IP` | `0` (off) | `max_requests_per_ip` |
| `AMBIDEPLOY_PROXY_RATE_LIMIT` | `off`, `20/50` | `rate_limit` |
| `AMBIDEPLOY_PROXY_TRUSTED_PROXIES` | `173.245.48.0/20,103.21.244.0/22` | `trusted_proxies` |
| `AMBIDEPLOY_PROXY_DENY_IPS` | `198.51.100.0/24` | `deny_ips` |

A rate written as `RATE` alone gets a burst of twice the rate.

## Custom error pages

Put static HTML files in `error_pages_dir`:

- `400.html`, `403.html`, `404.html`, `413.html`, `429.html`, `500.html`,
  `502.html`, `503.html`, `504.html`
- `maintenance.html`

The proxy reads them once at startup. A file must be UTF-8 and at most
64 KiB. A missing, oversized or unreadable file falls back to the built-in
page, and a warning is logged. The pages are served as they are, so they
cannot include the request's host or path.

## Metrics

The proxy's Prometheus output (the admin socket `/metrics`, and the
Reverse Proxy page) counts refusals:

| Metric | What it counts |
|---|---|
| `ambideploy_proxy_rate_limited_total` | 429 from a route or default rate limit |
| `ambideploy_proxy_in_flight_limited_total` | 429 from `max_requests_per_ip` |
| `ambideploy_proxy_ip_denied_total` | 403 from a route IP rule |
| `ambideploy_proxy_connections_denied_total` | connections closed by `deny_ips` |
| `ambideploy_proxy_connections_rate_limited_total` | connections closed by `connection_rate` |

## Limitations

- **Request headers are read with Pingora's fixed timeouts.** Each read
  waits at most 60 seconds, and headers are limited to 1 MiB and 256
  fields. A client that sends one byte per minute can hold a connection
  open. The connection rate and the in-flight limit bound how many such
  connections one address can open, but they do not stop a slow-header
  flood from many addresses.
- **No proxy-wide cap on open connections.** Pingora 0.9 has no hook when a
  connection closes, so connections are rate-limited when they are opened,
  but open connections are not counted.
- **Limits are in memory.** They are lost when the proxy restarts, and are
  not shared between servers. Each table keeps at most 131,072 clients.
  When it is full, idle entries are dropped first, then arbitrary ones. A
  flood from very many addresses can therefore reset an individual
  client's count.
- **Rate limiting starts after routing.** Requests for unknown hosts are
  answered 404 without being rate-limited. They still count against the
  connection and in-flight limits.
- **ACME HTTP-01 challenges skip every limit and IP rule**, so a
  restrictive allow list cannot block certificate renewal.
