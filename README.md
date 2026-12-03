# llm-service-rs

The Awesome Testing shop's LLM service: the Ollama chat, generate and tool-calling API, split out
of [backend-rs](https://github.com/slawekradzyminski/backend-rs) as its own service. Every public
URL, status code, header and body is what the backend answered before the split; the gateway
sends these four paths here and everything else to the backend.

| Endpoint | What it does |
|---|---|
| `POST /api/v1/ollama/generate` | Streams (SSE) a completion of a prompt |
| `POST /api/v1/ollama/chat` | Streams a chat answer, with the user's chat system prompt first |
| `POST /api/v1/ollama/chat/tools` | Streams a tool-calling chat: the service runs `get_product_snapshot` and `list_products` against the catalog and asks the model again |
| `GET /api/v1/ollama/chat/tools/definitions` | The tool definitions |

All four need a backend access token.

## How it talks to the backend

The backend still owns the users, their system prompts, the catalog and the traffic log. This
service calls its internal API with `X-Service-Token: ${LLM_SERVICE_TOKEN}` (the gateway answers
404 for `/internal/`, so only services on the Compose network reach it):

| Call | Used for |
|---|---|
| `POST /internal/v1/llm/introspect` `{"token"}` | The bearer token, checked by the backend's own `JwtTokenFilter` logic: `{"outcome":"user","username","roles"}`, `invalid` (401), `internal` (500: a deleted user's token, the course's kept bug) or `unavailable` (503) |
| `GET /internal/v1/llm/prompts?username=` | The effective chat and tool system prompts (404: the user is gone) |
| `GET /internal/v1/llm/products/{id}`, `GET /internal/v1/llm/products?name=` | A product as the backend's `ProductDto` JSON, for `get_product_snapshot` |
| `GET /internal/v1/llm/product-summaries?category&inStockOnly&limit&offset` | `{"products":[{"id","name"}],"total"}` for `list_products` |
| `POST /internal/v1/traffic/records` | The traffic record of every exchange a handler answered, sent before the response leaves; the backend masks, stores and publishes it as before |

Every call carries the request's `X-Request-Id` and a child `traceparent`. A backend that cannot
be reached while authenticating answers 503 `Database unavailable`, as the backend did when its
database was down.

## In the stack

awesome-localstack runs version 1.0.0 as `llm-service` on port 4007 (not published; the gateway
reaches it on the Compose network), and on the server one instance per site (awesome and
aitesters), each paired with that site's backend. The course compatibility stack has no
gateway: a pass-through nginx router on 127.0.0.1:14001 and :14002 sends the four Ollama paths
to the site's llm-service and everything else to its backend.

The service treats a request as same-origin only when its `Origin` matches the scheme, host
and port the service itself sees, which behind the gateway is often not the browser's. So list
every origin the frontend is served from (for example an isolated test stack on port 18081) in
`APP_CORS_ALLOWED_ORIGIN_PATTERNS`, here as well as in the backend's; otherwise the chat
requests get `403 Invalid CORS request`.

## Configuration

The service reads the backend's variables, with the backend's profile defaults
(`SPRING_PROFILES_ACTIVE`), so one Compose environment gives both the same behaviour:
`OLLAMA_BASE_URL`, `OLLAMA_MAX_TOOL_CALL_ITERATIONS`, `SECURITY_RATE_LIMIT_ENABLED`,
`SECURITY_RATE_LIMIT_TRUST_FORWARDED_HEADERS`, `SECURITY_RATE_LIMIT_OLLAMA_{USER,IP}_{CAPACITY,WINDOW}`,
`SECURITY_RATE_LIMIT_CACHE_*`, `SERVER_FORWARD_HEADERS_STRATEGY`, `APP_CORS_ALLOWED_ORIGIN_PATTERNS`,
`LOGGING_*`, `TRACING_*`. Its own:

| Variable | Default |
|---|---|
| `SERVER_PORT` | `4007` |
| `BACKEND_BASE_URL` | `http://backend:4001` |
| `LLM_SERVICE_TOKEN` | required |
| `BACKEND_CONNECT_TIMEOUT` / `BACKEND_READ_TIMEOUT` | `PT2S` / `PT10S` |
| `APP_BUG_MODE` | `false`: planted defects for manual-testing training, local stacks only |
| `APP_DEPLOYMENT` | unset; `production` marks a production deployment |

With `APP_BUG_MODE` on, the service refuses to start when `APP_DEPLOYMENT=production` or the
`server` or `aitesters` profile is active.

The image has no shell; Compose healthchecks run `["CMD", "/llm-service-rs", "healthcheck"]`
(`GET /actuator/health` on `SERVER_PORT`).

## Development

```bash
cargo fmt --all
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
docker build -t llm-service-rs:local . && scripts/container-smoke.sh llm-service-rs:local
```

Releases: bump `Cargo.toml`, merge to `master`, push a `vX.Y.Z` tag; `publish-image.yml` verifies
and publishes `slawekradzyminski/llm-service-rs` for amd64 and arm64.
