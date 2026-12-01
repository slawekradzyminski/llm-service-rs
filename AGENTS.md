# llm-service-rs contributor guide

The Ollama API of the Awesome Testing shop, split out of backend-rs (see `README.md`). Its
observable contract is backend-rs's for `/api/v1/ollama/*`: paths, status codes, headers, JSON
field names and order, SSE chunks, error texts, rate limits. Much of `src/` is backend-rs code
(the filter chain, body binding, validation, errors, rate limiting); keep it in step with
backend-rs when the backend's behaviour changes.

Use English for everything in this repository.

## Verification

Run after every change, before every commit (CI runs the same):

```bash
cargo fmt --all
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

On macOS put the pinned toolchain first on `PATH`
(`~/.rustup/toolchains/1.100-aarch64-apple-darwin/bin`). When the Dockerfile or runtime config
changes, also build the image and run `scripts/container-smoke.sh <image>`.

## Rules

- Behaviour changes come with a test; anything the e2e suite or the ai-testers course observes
  must stay as backend-rs had it (including the 500 for a valid token of a deleted user).
- Never send requests to the user's running stacks or to production.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
