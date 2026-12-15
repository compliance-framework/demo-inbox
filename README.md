# demo-inbox

Receives [effector-webhook](https://github.com/compliance-framework/effector-webhook) deliveries,
verifies their [Standard Webhooks](https://www.standardwebhooks.com/) signature, keeps the latest
in memory and shows them on a server-rendered page with no JavaScript. It runs as a container in
each demo sandbox and in local-dev, behind the sandbox's own sign-in. Go standard library only.
Image: `ghcr.io/compliance-framework/demo-inbox:X.Y.Z`.

## Routes

| Route | Does |
| --- | --- |
| `POST /hooks/{endpoint}` | Verifies the `v1` signature with `INBOX_WEBHOOK_SECRET` and stores the message under its signed `data.endpoint`: `201` with `Location: {INBOX_PUBLIC_URL}/m/{id}`. A repeated `webhook-id` (across all endpoints) answers `200` with the same `Location` and bumps the message's **seen ×N**. Refused: `400` missing/invalid headers, non-JSON body, or `data.endpoint` missing or not equal to `{endpoint}`, `401` no matching signature or timestamp over ±5 min, `413` body over 1 MiB |
| `GET /`, `GET /m/{id}` | The list (newest first, a tab per endpoint, refreshes every 10 s) and one message (headers, pretty JSON). No auth: that is the proxy's job |
| `GET /healthz` | `200 ok` |

`{endpoint}` must match effector-webhook's endpoint names, `^[a-z0-9][a-z0-9-]{0,62}$`, and the
payload's signed `data.endpoint`: the path is not covered by the signature and every endpoint shares
one secret, so a delivery re-posted to another path is refused (`400`) rather than stored twice.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `INBOX_WEBHOOK_SECRET` | required | `whsec_<base64 of 24–64 bytes>`, the effector endpoint's `secret` |
| `INBOX_PUBLIC_URL` | unset (no `Location`) | Where the browser reaches the inbox: `https://<slug>.<domain>/inbox` on the demo, `http://localhost:8090` in local-dev |
| `INBOX_MAX_MESSAGES` | `500` | Messages kept (1–10000); the oldest is dropped when full |
| `INBOX_ADDR` | `127.0.0.1:8080` | Listen address. The image sets `:8080` |

Pass the secret through the environment (an `env_file` or a secret store), never in a committed
file. The inbox never logs it or message bodies.

## Running it

```sh
export INBOX_WEBHOOK_SECRET="whsec_$(head -c 32 /dev/urandom | base64)"
export INBOX_PUBLIC_URL=http://localhost:8080
go run .   # http://localhost:8080/, loopback only

docker run --rm --env-file webhook.env -p 127.0.0.1:8090:8080 ghcr.io/compliance-framework/demo-inbox:0.1.0
```

In local-dev, compose runs it as `inbox` with `127.0.0.1:8090:8080`, and effector-webhook posts
to `http://inbox:8080/hooks/<endpoint>` with `allow_http: true`.

## Security model

Effect documents carry subject data (titles, evidence links, and with `subject_documents`
whole documents with emails and Slack IDs).

- **No auth of its own, so never on a public port.** On the demo, Caddy serves it at `/inbox/`
  (`handle_path /inbox/*`) after `forward_auth` checks the CCF sign-in, refuses `/inbox/hooks/*`
  from outside, and strips `Cookie` and `Authorization`. In local-dev it is open on
  `127.0.0.1:8090`, like the rest of the stack; the compose network can reach it.
- **Only signed deliveries are stored.** Constant-time HMAC check; timestamps over ±5 minutes
  are refused, which bounds replays; repeated `webhook-id`s are deduplicated whatever the path, and
  the endpoint tab comes from the signed `data.endpoint`, not the URL.
- **No script can run.** On the demo the inbox shares an origin with the signed-in CCF UI. Payload
  values go through `html/template` escaping, payload links are rendered only if absolute
  `http(s)`, and every response carries
  `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- **No cookies.** It sets none and keeps only the `Content-Type`, `User-Agent` and `webhook-*`
  request headers.
- **Memory only.** A restart empties it; CCF's effect view stays the record. Worst case memory is
  about `INBOX_MAX_MESSAGES` MiB.
- Distroless `static-debian13` image, running as uid 65532.

Pages use relative links only, so they work at `/` and under a prefix the proxy strips. Serve the
list at a URL ending in `/` (Caddy: `redir /inbox /inbox/ 308`).

## Development

`make test` (race detector), `make lint` (go vet + golangci-lint), `make build` (`dist/demo-inbox`).
release-please opens the release PR; merging it tags `vX.Y.Z` and publishes
`ghcr.io/compliance-framework/demo-inbox:X.Y.Z`, `X.Y`, `X` and `latest` (amd64, arm64).
