# M0 — verification report

Status: **complete for the five specified items.** Four of the five contradict the brief.
Two of those contradictions land on the M1 launch path.

Every result below is either read from live source at a pinned version or observed
through a local intercepting proxy. Where something could not be tested on this machine
it is marked **unverified** and classified downward, never upward.

- Platform: macOS 27.0 (Darwin), arm64
- Date of run: 2026-07-26
- Harness: `harness/probe.py` — see `README.md`
- Raw evidence: `results/classification.json` (per-stage events, exit codes, output)

---

## Summary

| Item | Brief said | Verified | Verdict |
|---|---|---|---|
| M0.1 Railway CLI | Class `2 or 3 [VERIFY]` | **Class 2** | Resolved — better than feared |
| M0.2 flyctl | Class 1 via `FLY_API_HOSTNAME` | **Class 1 via `FLY_API_BASE_URL`** | **Variable name is wrong** |
| M0.2 `gh` | Class 1 via `GH_HOST` | Class 1 via `GH_HOST` | Confirmed |
| M0.2 OpenAI / Anthropic SDK | Class 1 | Class 1, both languages | Confirmed |
| M0.2 Vercel CLI | Class 2 via `NODE_EXTRA_CA_CERTS` | **Class 2 on Node ≤ 24; broken on Node 26** | **Runtime-dependent** |
| M0.2 Supabase CLI | Go, Class 2, `SSL_CERT_FILE` (Unix) | **Bun, Class 2, `SSL_CERT_FILE` incl. macOS** | **Language is wrong** |
| M0.3 Wrangler | `CLOUDFLARE_API_BASE_URL` unconfirmed | **Confirmed, Class 1** | Resolved |
| M0.4 Sentry CLI | "Rust", transport unknown | **libcurl, not reqwest.** Class 1 | Resolved |
| M0.5 Go on macOS | Ignores `SSL_CERT_FILE` | **Confirmed**, source + empirical | Confirmed |

Full classification, all 15 targets:

| Tool | Class | Mechanism |
|---|---|---|
| flyctl | 1 | `FLY_API_BASE_URL` |
| GitHub CLI | 1 | `GH_HOST` |
| Wrangler | 1 | `CLOUDFLARE_API_BASE_URL` |
| Sentry CLI | 1 | `SENTRY_URL` |
| OpenAI SDK (py, node) | 1 | `OPENAI_BASE_URL` |
| Anthropic SDK (py, node) | 1 | `ANTHROPIC_BASE_URL` |
| Railway CLI | 2 | `HTTPS_PROXY` + `SSL_CERT_FILE` |
| Supabase CLI | 2 | `HTTPS_PROXY` + `SSL_CERT_FILE` |
| Vercel CLI | 2 / 3 | `NODE_EXTRA_CA_CERTS` — Node ≤ 24 only |
| python / httpx | 2 | `SSL_CERT_FILE` **only** |
| python / requests | 2 | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` **only** |
| node / undici fetch | 2 | `NODE_EXTRA_CA_CERTS` + `NODE_USE_ENV_PROXY` |
| curl | 2 | `CURL_CA_BUNDLE` |

---

## M0.1 — Railway CLI is Class 2

**The disputed fact resolves in our favour.** Railway does not need a bypass adapter.

### Source

`railwayapp/cli` `Cargo.toml`, identical at `v5.26.1` and `master` (v5.28.1):

```toml
reqwest = { version = "0.12.28", default-features = false, features = [
  "rustls-tls",
  "rustls-tls-native-roots",
  "json",
] }
```

Three facts make this Class 2, each read from the pinned crate source rather than
inferred:

1. `reqwest` 0.12.28 `Cargo.toml:148` — `rustls-tls = ["rustls-tls-webpki-roots"]`.
   Railway therefore enables **both** root sets, not one.
2. `reqwest` `src/async_impl/client.rs:693–705` — the two sets are **additive**. Webpki
   roots are extended into the store, then native certs are extended into the *same*
   `RootCertStore`. Both flags default to `true` (`client.rs:320–322`).
3. `rustls-native-certs` 0.8.1 `src/lib.rs` — `load_native_certs()` calls
   `CertPaths::from_env()` and, if `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, loads from
   those paths **instead of** the platform store. There is no platform guard; this
   applies on macOS too.

The union is the useful part: injecting our CA adds to the trust set rather than
replacing it, so unrelated TLS in the same process keeps working.

### Empirical

```
# control — proxy present, no CA injected
$ HTTPS_PROXY=http://127.0.0.1:8888 RAILWAY_API_TOKEN=ref_probe railway whoami
Failed to fetch: error sending request for url (https://backboard.railway.com/graphql/v2)
Caused by:
    2: invalid peer certificate: UnknownIssuer

# treatment — same, plus SSL_CERT_FILE
$ HTTPS_PROXY=http://127.0.0.1:8888 SSL_CERT_FILE=<ca>.pem RAILWAY_API_TOKEN=ref_probe railway whoami
Unauthorized. Please check that your RAILWAY_API_TOKEN is valid ...
```

Proxy-side, the control produced
`Client TLS handshake failed ... (tlsv1 alert unknown ca)` and the treatment produced
`POST https://backboard.railway.com/graphql/v2 << 200 OK`. The 401 is Railway's, reached
through us — the transport worked end to end.

### Two secondary findings

- **No base-URL override exists.** `RAILWAY_ENV` (`src/config.rs:306–329`) selects among
  three hardcoded hosts — `railway.com`, `railway-staging.com`, `railway-develop.com`.
  It cannot be pointed at our edge. Railway is proxy-plus-CA only, which is why it stays
  a poor launch choice even though it is Class 2.
- **`railway` disables certificate validation when `RAILWAY_ENV=dev`**
  (`src/client.rs:73`, `src/oauth.rs:34`: `danger_accept_invalid_certs(... Environment::Dev)`).
  Not our vulnerability, but worth knowing before we recommend the tool.

### Doc impact

§3.2 Railway row: `2 or 3 [VERIFY]` → `2 (confirmed)`. §0.1's pre-approved fallback for
Railway is not needed. §13 PR target #5 loses half its rationale — `rustls-tls-native-roots`
is already enabled; only the missing `RAILWAY_API_URL` is still worth contributing.

---

## M0.2 — the six launch tools

### flyctl — the brief names a variable that does not exist

`FLY_API_HOSTNAME` appears nowhere in `superfly/flyctl` v0.4.74. The real key is
`FLY_API_BASE_URL` (`internal/config/config.go:22`). Probing `FLY_API_HOSTNAME` produced
no redirect at all; `FLY_API_BASE_URL` redirected and the request decoded cleanly.

flyctl also splits its surface across **four** independently overridable endpoints
(`internal/config/config.go:22–25, 49–52`):

| Variable | Default | Carries |
|---|---|---|
| `FLY_API_BASE_URL` | `https://api.fly.io` | GraphQL / control plane |
| `FLY_FLAPS_BASE_URL` | `https://api.machines.dev` | Machines API — **the deploy path** |
| `FLY_METRICS_BASE_URL` | `https://flyctl-metrics.fly.dev` | telemetry |
| `FLY_SYNTHETICS_BASE_URL` | — | monitoring |

Plus `FLY_REGISTRY_HOST` for image push, which is Docker registry auth rather than a
bearer header.

Only `FLY_API_BASE_URL` is confirmed empirically here, because `auth whoami` is a GraphQL
call. The other three are confirmed from source and need a machines-level probe.

**This is the M1 acceptance criterion's real shape.** "An agent completes a real deploy"
is not one upstream — it is at least `api.fly.io` and `api.machines.dev`, and the image
push is a different auth mechanism entirely. M1 should either scope to the control plane
explicitly or plan for multi-host handles from the start.

flyctl also contacts `clientsdk.launchdarkly.com` on startup for feature flags. Any
sandbox egress allowlist needs that host or flyctl stalls.

### GitHub CLI — confirmed

Class 1 via `GH_HOST`. The redirect is proven by contact with our listener; the
subsequent TLS rejection is the Go-on-macOS issue in M0.5, not an endpoint-override
failure. In production the edge presents a publicly-trusted certificate.

### OpenAI and Anthropic SDKs — confirmed, both languages

Class 1 via `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`; requests decoded at our listener in
all four cases. All four are additionally Class 2 capable, which gives a fallback:

- Python (httpx): `SSL_CERT_FILE`
- Node: `NODE_EXTRA_CA_CERTS` **or** `SSL_CERT_FILE`, but only with `NODE_USE_ENV_PROXY=1`

### Vercel CLI — Class 2, but only on Node ≤ 24

This one is not a static property of the tool. Identical CLI binary, identical env:

| Node | Result |
|---|---|
| 22.23.1 | `request api.vercel.com /v2/user` → `403`. **Full interception.** |
| 24.18.0 | `request api.vercel.com /v2/user` → `403`. **Full interception.** |
| 26.5.0 | `TypeError: fetch failed`, **zero packets reach the proxy** |

**Mechanism.** Vercel builds its proxy dispatcher from its own bundled undici and then
hands it to the platform's `fetch`:

```js
// dist/chunks/fetch-proxy-R3JZNXBZ.js
import { Agent, ProxyAgent } from "undici";        // bundled 6.28.0
export class EnvProxyDispatcher { ... }

// dist/index.js
if (hasProxyConfig()) setFetchDispatcher(new EnvProxyDispatcher());

// dist/chunks/chunk-52QYYTM5.js  (src/util/fetch.ts)
function fetch(input, init) {
  const options = { ...init };
  if (fetchDispatcher) options.dispatcher = fetchDispatcher;
  return globalThis.fetch(input, options);          // Node 26 = undici v7
}
```

An undici 6 dispatcher driven by an undici 7 handler never establishes a socket. I
confirmed this is version skew and not a property of undici itself: a `ProxyAgent` taken
from Node 26's *own* undici tunnels through the same proxy and returns 200.

Two things follow. It **fails closed** — no silent bypass, no credential leaked past us,
which is the correct direction to fail. And it is a bug with a small fix, which changes
the §13 argument: the cheapest Vercel contribution is now aligning the dispatcher with
the runtime, not adding a base-URL override.

**`doctor` consequence:** class is a property of the TLS stack *and the runtime version
underneath it*. `doctor` must report the Node version for any Node CLI, and the matrix
needs a "verified against" column. The brief's model of class as a fixed per-tool
attribute does not survive this case.

### Supabase CLI — not a Go program

The shipped `supabase_darwin_arm64` binary at v2.109.1 is a **Bun 1.3.13** compiled
executable with vendored BoringSSL — `bun-v1.3.13`, `bun.sh`, and
`build/release/tmp_modules/internal/crypto/x509.ts` all appear in the binary. The repo
carries both `apps/cli` and `apps/cli-go`; the release artifact is the former.

This resolves what first looked like contradictory data. Supabase honored `SSL_CERT_FILE`
on macOS while flyctl and `gh` did not, which would be impossible if all three were Go.
They are not: Bun reads `SSL_CERT_FILE` on every platform.

Intercepted request, which is also the adapter definition:

```
POST/GET api.supabase.com /v1/projects
Authorization: Bearer sbp_<40 chars, base64url>
```

It also posts to `eu.i.posthog.com/batch/` — another egress-allowlist host.

**Doc impact:** §3.2 language column. Also §13 PR target #2, which is premised on
"Go, clean REST API, low-effort PR" — the language half is wrong, so re-scope before
committing effort.

---

## M0.3 — Wrangler `CLOUDFLARE_API_BASE_URL` confirmed

From the shipped npm artifact, `wrangler@4.114.0`, `wrangler-dist/cli.js`:

```js
getCloudflareApiBaseUrlFromEnv = getEnvironmentVariableFactory({
  variableName: "CLOUDFLARE_API_BASE_URL",
  deprecatedName: "CF_API_BASE_URL"
});
getCloudflareApiBaseUrl = (complianceConfig) =>
  getCloudflareApiBaseUrlFromEnv()
  ?? `https://api${...}.cloudflare.com/client/v4`;
```

Confirmed empirically: the override redirected and the request decoded at our listener.

Two details for the adapter. The default carries the `/client/v4` path prefix, so an
override must supply one too. `CF_API_BASE_URL` still works as a deprecated alias.

Wrangler is additionally Class 2 via `NODE_EXTRA_CA_CERTS` or `SSL_CERT_FILE`, and unlike
the Vercel CLI it honors proxy env vars **without** `NODE_USE_ENV_PROXY`.

---

## M0.4 — Sentry CLI is libcurl, not reqwest

`getsentry/sentry-cli` `Cargo.toml` declares `curl = "0.4.46"` and no `reqwest`. Platform
linkage is deliberate:

```toml
[target."cfg(unix)".dependencies]
openssl-probe = "0.1.5"

# Use static curl/SSL on non-macOS platforms
# We link dynamically on macOS; that way we can support self-signed certificates
# trusted in the macOS keychain.
[target."cfg(not(target_os = \"macos\"))".dependencies]
curl = { version = "0.4.46", features = ["static-curl", "static-ssl"] }
```

Confirmed against the shipped binary (`@sentry/cli` 3.6.2): `otool -L` shows
`/usr/lib/libcurl.4.dylib` and `Security.framework`.

So: macOS uses system libcurl and the keychain; Linux uses static curl + static OpenSSL
with `openssl-probe` locating the store. Empirically Class 1 via `SENTRY_URL`, and Class 2
via `CURL_CA_BUNDLE` or `SSL_CERT_FILE`.

Note that vendored-libcurl is a **fourth** TLS archetype not present in §3.1, and the
`sill ca` battery already covers it via `CURL_CA_BUNDLE`.

---

## M0.5 — Go on macOS ignores `SSL_CERT_FILE`

Confirmed from Go source and reproduced twice.

`src/crypto/x509/root_darwin.go`:

```go
// macOS has no default SSL_CERT_{FILE,DIR} paths.
var certFiles, certDirectories []string
```

`loadSystemRoots()` in `root.go:137` does read `SSL_CERT_FILE` and `SSL_CERT_DIR`, but on
Darwin it is not the path that runs: verification is delegated to Security.framework via
`systemVerify`. `root_unix.go`'s build tag lists `aix, dragonfly, freebsd, js/wasm, linux,
netbsd, openbsd, solaris, wasip1` — **darwin is deliberately absent.**

Empirically, on macOS with the proxy trusted by nothing else, both Go CLIs rejected our
CA under `SSL_CERT_FILE` and `SSL_CERT_DIR`:

- flyctl → `tls_failed_client` for `api.fly.io`
- `gh` → `tls_failed_client` for `api.github.com`

Meanwhile Rust (`railway`), Bun (`supabase`), Python and libcurl all accepted it on the
same machine with the same CA. The variable is not the problem; the platform path is.

**This is much less important than it looks**, and the brief overweights it. The target
environments in §1 — Claude Code on the web, Codex cloud, Cursor background agents,
Devin — are Linux containers. macOS is where `doctor` runs, not where brokering happens.
Both Go CLIs tested have a clean Class 1 override anyway, so neither needs CA injection
on any platform.

**Answering the second half of M0.5 — is keychain injection viable?** Not needed for
these tools, and not worth building: it requires user authorization, does not generalize,
and every Go CLI we care about has a base-URL override. Recommendation: **do not pursue
keychain injection.** On macOS, Go CLIs are Class 1 or bypass.

### Unverified — stated rather than assumed

The Linux behaviour of Go CLIs is **not confirmed on this machine.** There is no Docker
or Linux runtime available here. Source evidence is strong (`root_unix.go` includes linux
and `loadSystemRoots` reads both variables) but per §0.1 rule 3 that is inference, not
observation. The harness must run on Linux in CI before the matrix publishes a Linux
column. Tracked as follow-up.

---

## Archetype corrections to §3.1

Two of the three archetype rows are wrong in ways that matter for `sill ca`.

**Python is two archetypes, not one.** The brief lists `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` against "httpx+certifi, requests" as though the
set were shared. Measured, they are **disjoint**:

| Stack | Honors | Ignores |
|---|---|---|
| httpx | `SSL_CERT_FILE` | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `SSL_CERT_DIR` |
| requests | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` | `SSL_CERT_FILE`, `SSL_CERT_DIR` |

Neither honors the other's variable. This is the strongest argument for `sill ca` emitting
the full battery rather than a targeted variable — the battery is not defensive padding,
it is required.

**Node has an opt-in that post-dates the brief.** §10 says "set an explicit ProxyAgent —
undici ignores `HTTPS_PROXY`". Node 24 added `NODE_USE_ENV_PROXY`, and with it plain
`fetch` honors proxy env vars:

```
control_no_ca                             tls_rejected=-           (proxy ignored)
control_no_ca + NODE_USE_ENV_PROXY=1      tls_rejected=api.openai.com  (proxy honored)
ca:NODE_EXTRA_CA_CERTS + NODE_USE_ENV_PROXY=1   INTERCEPTED
```

So for Node ≥ 24 the paste block gains one line and needs no code change in the client.
For Node < 24 the brief's rule stands. `doctor` must branch on version.

`SSL_CERT_DIR` failed for every tool tested even with a correct `c_rehash` layout
(`<subject_hash>.0`). Prefer `SSL_CERT_FILE` everywhere; keep `SSL_CERT_DIR` in the
battery as a cheap extra.

---

## Escalations under §0.1

None of these are blockers. All four change something written down.

1. **flyctl variable name.** `FLY_API_HOSTNAME` → `FLY_API_BASE_URL`. Doc impact: §3.2,
   §7 M1. Trivial fix, but M1 launches on this tool and the value was wrong.
2. **flyctl is multi-host.** A real deploy spans `api.fly.io`, `api.machines.dev` and a
   registry. Doc impact: §7 M1 acceptance criterion. Needs a scoping decision — see below.
3. **Vercel CLI is runtime-dependent.** Doc impact: §3.2 (needs a runtime column), §13
   (cheaper fix available than the one listed). Also a new `doctor` requirement.
4. **Supabase CLI is Bun, not Go.** Doc impact: §3.2, §13 PR target #2.

**Recommendation on (2):** keep M1's acceptance criterion but state it precisely as
"control-plane deploy through `api.fly.io` and `api.machines.dev`", and treat the registry
push as explicitly out of scope for M1. Registry auth is a different mechanism and
bundling it into M1 risks the milestone for a problem better solved once, later.

---

## What this changes about M1

The brief chose flyctl over Railway because flyctl is Class 1 with a clean override and
Railway's stack was disputed. Both halves moved:

- flyctl **is** Class 1 and remains the right launch target — the override is real, just
  named differently. But it is four endpoints, not one.
- Railway is Class 2 and safe to broker, so it no longer needs to wait for M3's bypass
  work. It still lacks a base-URL override, so it exercises the proxy-plus-CA path.

That is a useful pairing rather than a reason to switch: flyctl proves Class 1 and
Railway proves Class 2, which is the whole substitution surface. Suggest M1 keeps
OpenAI + Anthropic + flyctl as specified and adds Railway as the Class 2 case, since the
harness already proves it works and the alternative is shipping M1 with the Class 2 path
untested end to end.
