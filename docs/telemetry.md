# Telemetry (OpenTelemetry)

When enabled, `secretd` exports all three OpenTelemetry signals over
OTLP/HTTP to a collector or backend of your choice (e.g. an OTel collector in
front of VictoriaMetrics, VictoriaLogs and VictoriaTraces):

- **traces**: one server span per HTTP request, with the database calls it made
  as child spans; a caller's W3C `traceparent` is continued, and outbound calls
  (OIDC provider, sync providers) carry it on;
- **metrics**: request duration, authentication attempts, secret reads/writes;
- **logs**: the existing `tracing::info!`/`warn!`/`error!` call sites, each record
  tagged with the trace and span id it was logged in.

Disabled by default. With it off no exporter is built, no request span or
propagation happens, and stdout logging and shutdown behave exactly as before.
With it on, stdout logging is unchanged too: the spans made for export are kept
out of the console output.

`secretd-cli` does not export anything.

## Nothing secret is exported

This is a secrets manager, so the instrumentation is deliberately narrow:

- spans record only the HTTP method, the **matched route pattern**
  (`/v1/:mount/data/*path`, never the raw path, which holds secret names), the
  status code, and for DB spans `db.system`/`db.operation`. Function arguments
  are never recorded (`skip_all`); request bodies, headers, query strings and
  tokens never are;
- tower-http's own request span (which records the full URI, query string
  included, e.g. an OIDC `?code=`) is not exported;
- metric attributes are fixed strings (method, route pattern, status, result);
- log records carry exactly what the stdout line says. No log line holds a
  secret value or credential, but some hold identifiers your log store will
  then keep: OIDC subjects and provider role names on refused logins, the login
  provider name a client sent, a secret's path and name when its audit entry
  could not be written, and the SQLite database path at startup.

## What gets traced

```text
http.request  (server span; otel.name "<METHOD> <route>")
  ├─ get_vault_mount / get_namespace   (db.system = sqlite | postgresql)
  ├─ find_secret / get_secret / create_secret / update_secret / ...
  ├─ resolve_api_key / subject_is_live (native API auth, postgresql)
  └─ write_audit
```

Every `SecretBackend` method is a span, as are the native API's key lookup,
token-liveness check and audit write. sqlx's own per-statement events
(`sqlx::query`, at `debug`) are exported as log records inside the same trace
when `RUST_LOG` lets them through, e.g. `RUST_LOG=info,sqlx::query=debug`.
They carry the SQL text with `?`/`$1` placeholders, never the bound values.

Requests refused before routing (a bad Vault token, which the auth layer
rejects before the Vault router matches a route) and 404s are recorded under the
route `unmatched`; the web UI is `/ui/*`.

## What gets measured

| Instrument | Type | Attributes |
|---|---|---|
| `http.server.request.duration` | histogram, seconds | `http.request.method`, `http.route`, `http.response.status_code` |
| `secretd.auth.attempts` | counter | `auth.method` (`bearer`, `login`, `passkey`, `oidc`), `auth.result` (`success`, `failure`, `rate_limited`, `error`) |
| `secretd.secret.operations` | counter | `secret.operation` (`read`, `write`), `secret.result` (`ok`, `not_found`, `conflict`, `error`) |

`bearer` counts every token check on an API request (Vault token, API key or
session, on every API); `login` is `POST /api/v1/auth/login` (a password that
still needs its second factor counts as `failure`); `oidc` is the OIDC callback.
A read is one decrypted secret value, whichever API asked for it.

## Config

Like the rest of `secretd`'s configuration, telemetry is set from the
environment:

```bash
SECRETD_TELEMETRY_ENABLED=true
SECRETD_TELEMETRY_OTLP_ENDPOINT=http://localhost:4318   # OTLP/HTTP base endpoint
SECRETD_TELEMETRY_SERVICE_NAME=secretd
SECRETD_TELEMETRY_SAMPLE_RATIO=1.0                      # trace sampling, 0.0-1.0
```

| Setting | Env var (first set wins) | Default | Meaning |
|---|---|---|---|
| enabled | `SECRETD_TELEMETRY_ENABLED` (`OTEL_SDK_DISABLED=true` forces it off) | `false` | Turn export on. |
| otlp_endpoint | `SECRETD_TELEMETRY_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4318` | Base endpoint; `/v1/traces`, `/v1/metrics` and `/v1/logs` are appended. |
| service_name | `SECRETD_TELEMETRY_SERVICE_NAME`, `OTEL_SERVICE_NAME` | `opensourcepasswordmanager` | `service.name` resource attribute. |
| sample_ratio | `SECRETD_TELEMETRY_SAMPLE_RATIO` | `1.0` | Fraction of new traces sampled; a caller's sampling decision is followed. Metrics and logs are not sampled. |

A malformed value stops startup. The endpoint must be plain `http://` (the
exporter is built without TLS); run the collector on the same host or network.
A collector that wants auth gets it from the standard env var, e.g.
`OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20<token>` (URL-encoded).

`RUST_LOG` filters exported logs the same as stdout; the exporter's own crates
(`opentelemetry*`, `hyper`, `reqwest`, `h2`, `tonic`, `tower`) are never exported.

## Shutdown

With telemetry on, `secretd` shuts down gracefully on SIGINT/SIGTERM: it stops
accepting connections, lets in-flight requests finish, then flushes the
batched spans, metrics and logs. Killing it outright (SIGKILL) loses up to the
last few seconds of telemetry.

## Local verification

```bash
docker run -d --name jaeger -p 16686:16686 -p 4318:4318 jaegertracing/all-in-one:latest
SECRETD_TELEMETRY_ENABLED=true cargo run --bin secretd
```

Send a few requests, then open `http://localhost:16686` and search for service
`opensourcepasswordmanager`. To check propagation, send
`traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01` with a
request and search for that trace id.
