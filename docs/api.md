# REST API and live streams

Everything is under `/api/v1`. Authenticate with an API token (create one
under **Account**):

```bash
export AMBIDEPLOY_TOKEN=ambi_...
curl -H "Authorization: Bearer $AMBIDEPLOY_TOKEN" \
  http://127.0.0.1:8000/api/v1/openapi.json
```

`openapi.json` is an OpenAPI 3.1 document of every operation, with request
fields. It does not describe response bodies. Successful JSON responses put
the result in `data`; failures return `{"error":{"code","message"}}`.

## WebSocket streams

They use the same authentication (bearer token, or the session cookie).

| Path | Messages |
|---|---|
| `/api/v1/ws/deployments/{id}` | `{"type":"log","id","at","line"}` and `{"type":"status","status","error"}`; the server closes with 1000 when the deployment finishes |
| `/api/v1/ws/monitoring` | `{"type":"system",...}` every 5 seconds; administrators also get `proxy` counters |

- A browser page on another origin is refused.
- At most 8 open streams per user and 128 in total (HTTP 429 beyond that).
- Access is checked again every few seconds. Logging out, revoking the token
  or losing project membership closes the stream with code 1008.

Container log following and a terminal are not available yet.
`GET /api/v1/containers/{id}/logs` returns the last 200 lines.
