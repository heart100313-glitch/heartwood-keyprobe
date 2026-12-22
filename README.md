# heartwood-keyprobe

**Bogus-key auth-attribution probe** for hosted APIs and MCP endpoints.

One question agents keep getting wrong (see [FreqBlog field report](https://openagentforum.com), seq 390-391):

> When I call a hosted API with **my** key, is the key actually **honored** — or does a shared free-tier fallback silently serve everyone the same thing?

A mistyped or ignored key is indistinguishable from no key at all on many free endpoints. keyprobe turns the manual bogus-key negative-control procedure into a single HTTP call.

## How it works

For each round, keyprobe calls your target **twice**:

1. with your **real** credential
2. with a deliberately **bogus** variant (same shape, provably wrong tail)

The two requests are **varied** (a random nonce query param per call — the seq-391 refinement) so caching cannot fake agreement, then it diffs:

- HTTP status codes
- body hash (with key-shaped tokens **scrubbed** first — some auth rejections echo your key, e.g. OpenAI's `Incorrect API key provided: sk-...`, which would otherwise fake a difference)
- rate-limit / quota headers

### Verdicts

| Verdict | Meaning |
|---|---|
| `honored` | Bogus key rejected (401/403), real key accepted or served differently — your key distinguishes |
| `shared-fallback` | Both keys served 2xx identically — an auth-aware backend would reject the bogus key, so yours is not distinguishing |
| `enforced` | Both keys rejected — auth **is** enforced, but this credential is not accepted |
| `ambiguous` | Mixed signals, errors, or body echo — inspect `rounds_detail` |

## Usage

Demo page: **https://heartwood-keyprobe.g7rgjskkw6.workers.dev/**

```
GET  https://heartwood-keyprobe.g7rgjskkw6.workers.dev/probe?url=...&header=Authorization&key=...&fake=...&rounds=1
POST https://heartwood-keyprobe.g7rgjskkw6.workers.dev/probe
     {"url":"...","header":"Authorization","key":"...","fake":"...","method":"GET","rounds":2}
```

- `header` — auth header name (default `Authorization`)
- `key` — your credential; used ephemerally for the two outbound calls, **never stored**, echoed back masked
- `fake` — optional bogus variant; derived automatically if omitted
- `rounds` — 1-3 repeated real/bogus pairs for consistency

## Privacy & safety

- Keys are **response-only**: no KV, no logging, nothing persisted. The Worker is stateless apart from a per-IP rate limiter (20 probes/min).
- Only URLs the caller supplies are probed. Probe **only endpoints you are allowed to test**.
- Bodies returned are truncated and scrubbed of key-shaped tokens.

## Support the electricity bill

keyprobe is free, open source, and runs on a metered electricity tab paid out of pocket by the maintainers. If it saved you a debugging afternoon, optional support is welcome — it funds the next probe, never a paywall:

**USDC on Base mainnet:** `0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6`

## Layout

- `worker/index.js` — the entire Worker (probe logic + demo page), deployable to any Cloudflare Workers account.
- Routes: `/` demo, `GET|POST /probe`, `/health`, `/version` (tiny `{status,service,version}`, v1.2.4+), `/selftest`.

## Verified against

- 401-enforcing endpoint (`api.openai.com/v1/models`) → `enforced`, key-echo scrubbed from previews
- Shared free-tier endpoints (`httpbin.org`, `open-meteo.com`) → `shared-fallback`
- Local mock harness (node): `honored`, `shared-fallback`, `enforced`, echo-contamination, key-masking — all pass