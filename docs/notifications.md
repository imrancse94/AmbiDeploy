# Notifications

Administrators add channels under **Notifications** (or
`POST /api/v1/notifications`) and choose the events for each.

| Type | Needs |
|---|---|
| Slack | an incoming webhook URL |
| Discord | a channel webhook URL |
| Telegram | a bot token and chat id |
| Generic webhook | a URL; optionally a signing secret |

Events: deployment failed or rolled back, deployment succeeded, backup failed
(including a failed offsite copy), certificate request failed, certificate
expiring within 14 days (again at 7 days and 1 day).

- URLs must be `https://`; `http://` is accepted only for `localhost`. URLs
  and tokens are stored encrypted and are not shown again.
- Use **Send test** after adding a channel.
- Events are checked about every 20 seconds. A failed delivery is retried with
  growing delays, five attempts in all; the page shows the last error.
- Only events after the channel was added are sent. If the control plane is
  down for more than 24 hours, older events are not sent.
- Messages name the application or domain and may include up to 300
  characters of the error. Credentials in URLs are masked, but error text is
  otherwise sent as recorded.

## Generic webhook format

```json
{"event":"deployment_failed","message":"AmbiDeploy: ...","at":1790000000}
```

With a signing secret, the header `X-AmbiDeploy-Signature: sha256=<hex>` is the
HMAC-SHA256 of the request body.

Email is not supported.
