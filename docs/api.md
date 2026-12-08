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
| `/api/v1/ws/containers/{id}/logs` | `{"type":"log","line"}`: the last 200 lines, then new ones. Anyone who can see the application |
| `/api/v1/ws/containers/{id}/terminal` | a `/bin/sh` in the container, owners and administrators only (see below) |
| `/api/v1/ws/monitoring` | `{"type":"system",...}` every 5 seconds; administrators also get `proxy` counters |

- A browser page on another origin is refused.
- At most 8 open streams per user and 128 in total (HTTP 429 beyond that).
- Access is checked again every few seconds. Logging out, revoking the token
  or losing project membership closes the stream with code 1008.

## Terminal

Binary frames carry terminal bytes both ways. A text frame
`{"resize":[cols,rows]}` sets the size.

- Only containers AmbiDeploy manages, running as the image's user, never
  privileged. The image needs `/bin/sh`.
- Opening and closing are audited. What is typed is not recorded.
- At most 8 shells per server; one closes after 15 idle minutes.
- On close, the shell is sent an interrupt and `exit`. A program that ignores
  both can keep running inside the container until it is redeployed.

There is no terminal screen in the dashboard or CLI yet; use a WebSocket
client that can send binary frames. `GET /api/v1/containers/{id}/logs`
returns the last 200 lines without a WebSocket.
