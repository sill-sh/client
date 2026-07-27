# CLI and SDK credential-brokering compatibility

Which command-line tools can have their API endpoint redirected or their TLS intercepted,
and exactly which environment variable does it.

Every row is measured, not inferred. The method is in `README.md` and the harness that
produced these results is in this repository — run it yourself against the same tools and
you should get the same table.

**Last run: 2026-07-26 · macOS 27.0 arm64 · Node 26.5.0 · Python 3.13**

**Corrected 2026-07-27** from a brokered run in a real Claude Code sandbox: the flyctl and
`gh` rows are Class 2, not Class 1. Both have an endpoint override that cannot carry a
session credential, which is a redirect without authentication rather than a working one.

---

## How to read this

**Class** describes how a tool's HTTP stack can be redirected. It is a property of the
TLS stack, not of the vendor — and, as the Vercel row shows, sometimes of the runtime
version underneath it.

| Class | Meaning | What it costs you |
|---|---|---|
| **1** | Honors a base-URL override | One environment variable. No proxy, no certificate, no process |
| **2** | No override, but honors an injected CA bundle | A proxy variable, a CA variable, and a PEM file the agent writes |
| **3** | Compiled-in roots, pinning, or a broken proxy path | Cannot be intercepted — call the provider's API directly instead |

A tool that is both Class 1 and Class 2 is listed as Class 1: the override is strictly
cheaper and cannot be defeated by a TLS change.

---

## Tools

| Tool | Version tested | Runtime | Class | Variable | Also works |
|---|---|---|---|---|---|
| **flyctl** | 0.4.74 | Go | **2** ⚠ | `FLY_API_BASE_URL` covers GraphQL only | `SSL_CERT_FILE` (Linux). Class 3 on macOS — see note |
| **GitHub CLI** | 2.87.3 | Go | **2** ⚠ | `GH_HOST` cannot carry a session | `SSL_CERT_FILE` (Linux). Class 3 on macOS |
| **Wrangler** | 4.114.0 | Node | **1** | `CLOUDFLARE_API_BASE_URL` | `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` |
| **Sentry CLI** | 3.6.2 | Rust / libcurl | **1** | `SENTRY_URL` | `CURL_CA_BUNDLE`, `SSL_CERT_FILE` |
| **OpenAI SDK** | py 2.48.0 / node 6.x | Python, Node | **1** | `OPENAI_BASE_URL` | see runtime rows |
| **Anthropic SDK** | py 0.120.0 / node | Python, Node | **1** | `ANTHROPIC_BASE_URL` | see runtime rows |
| **Railway CLI** | 5.26.1 | Rust / rustls | **2** | `SSL_CERT_FILE` | — |
| **Supabase CLI** | 2.109.1 | **Bun** | **2** | `SSL_CERT_FILE` | — |
| **Vercel CLI** | 57.0.0 | Node | **2** ⚠ | `NODE_EXTRA_CA_CERTS` | **Node ≤ 24 only** — see note |

### Runtime archetypes

The tool rows above inherit from these. If your tool is not listed, find its runtime here.

| Runtime | Class | Honors | Explicitly does **not** honor |
|---|---|---|---|
| Python / **httpx** | 2 | `SSL_CERT_FILE` | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `SSL_CERT_DIR` |
| Python / **requests** | 2 | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` | `SSL_CERT_FILE`, `SSL_CERT_DIR` |
| Node / **undici** (`fetch`) | 2 | `NODE_EXTRA_CA_CERTS` **+ `NODE_USE_ENV_PROXY=1`** | proxy env vars alone |
| **curl** / libcurl | 2 | `CURL_CA_BUNDLE`, `SSL_CERT_FILE` | — |
| Rust / rustls + native-roots | 2 | `SSL_CERT_FILE` (all platforms) | — |
| Rust / rustls + webpki-roots only | 3 | nothing — roots compiled in | — |
| Go / crypto-x509 | 2 on Linux, **not on macOS** | `SSL_CERT_FILE` (Linux) | `SSL_CERT_FILE` on macOS |

---

## Notes that will cost you an afternoon

**Vercel CLI breaks on Node 26.** Identical binary, identical variables:

| Node | Result |
|---|---|
| 22.23.1 | intercepted, `403` from `api.vercel.com` |
| 24.18.0 | intercepted, `403` from `api.vercel.com` |
| 26.5.0 | `TypeError: fetch failed`, nothing reaches the proxy |

The CLI builds a proxy dispatcher from its bundled undici 6.28 and passes it to
`globalThis.fetch`, which on Node 26 is undici v7. The handler interfaces are
incompatible, so no socket is ever opened. It fails closed rather than leaking, but it
fails. Use Node ≤ 24, or call `api.vercel.com` directly.

**Node needs an opt-in before it reads proxy variables.** `undici` — which backs global
`fetch` — ignores `HTTPS_PROXY`. Node 24 added `NODE_USE_ENV_PROXY=1`, which fixes it
without code changes. Below Node 24 you need an explicit `ProxyAgent` in the application.

**Go ignores `SSL_CERT_FILE` on macOS.** Not a bug in your setup:
`crypto/x509/root_darwin.go` says *"macOS has no default SSL_CERT_{FILE,DIR} paths"* and
verification is delegated to Security.framework. `root_unix.go`'s build tag omits darwin
deliberately. On Linux the variable works. See golang/go#37907.

**Python's two HTTP libraries have disjoint variables.** `httpx` honors only
`SSL_CERT_FILE`; `requests` honors only `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE`.
Neither reads the other's. If you are setting one variable, you are configuring half your
dependency tree — set the whole battery.

**`SSL_CERT_DIR` is not a substitute for `SSL_CERT_FILE`.** It failed for every tool
tested, including with a correct OpenSSL `c_rehash` layout. Set both; rely on the file.

**The Supabase CLI is not a Go program.** The shipped binary is Bun 1.3.13 with vendored
BoringSSL. This is why it honors `SSL_CERT_FILE` on macOS when Go CLIs do not.

**flyctl is four endpoints, not one, and only one of them can be brokered by base URL.**
Measured in a real cloud sandbox rather than inferred (F11):

- `FLY_API_BASE_URL` keeps a path prefix and brokers GraphQL. Two allowed `api.fly.io`
  requests in the audit log confirm it.
- `FLY_FLAPS_BASE_URL` **drops the path**, so the Machines API leg arrives with no session
  and is refused. There is nowhere to put the second factor, exactly as with `GH_HOST`.
- The image push uses a registry with Docker auth, which is not brokered at all.
- `FLY_METRICS_BASE_URL` and `FLY_SYNTHETICS_BASE_URL` exist if you want the full surface.

So a deploy configured only by base URL brokers *half* of itself, and the half that fails
fails as a **Fly** authentication error, because the handle reaches Fly as a token. That is
worse than a clean failure: the working half is evidence the configuration is right. Use
the proxy path for flyctl, which on macOS means it cannot be brokered at all.

This row said Class 1 until the sandbox run. The `note` in `tools.toml` had described the
extra endpoints correctly since M0 — in prose, where it constrained nothing.

**Tools phone home to hosts you did not expect.** If you run behind an egress allowlist,
budget for these — each one was observed during testing, and a blocked one can stall the
tool rather than fail it:

| Tool | Also contacts |
|---|---|
| flyctl | `clientsdk.launchdarkly.com` |
| Supabase CLI | `eu.i.posthog.com` |
| Vercel CLI | `sentry.io` |
| Railway CLI | `api.github.com` (update check) |
| Wrangler | `api.github.com` |

---

## Coverage and limits

Stated plainly, because a compatibility table nobody can check is marketing.

- **Linux is not yet measured.** Every result here is from macOS. The Go rows in
  particular are expected to differ on Linux, and that is exactly where cloud agent
  sandboxes run. Treat the Linux column as source-derived until the harness runs in CI on
  Linux.
- **One version each.** Class turned out to be version-dependent at least once (Vercel).
  A row is a claim about the version in the table, not about the tool forever.
- **Absence of evidence classifies downward.** Where a tool could not be observed, the
  harness records Class 3 and `inconclusive` rather than guessing. No row here says a
  variable works unless an intercepted request proved it.
- **AWS is deliberately absent.** SigV4 signs the request with the secret, so there is
  nothing to substitute. Credentials must be minted, not brokered.
