# Compatibility verification harness

Decides, by observation, how a given CLI or SDK can be redirected: base-URL override,
CA injection, or neither. Produces `COMPATIBILITY.md` and the evidence behind it.

MIT licensed and public on purpose. The table is only worth something if you can rerun it.

## Running it

```sh
uv tool install mitmproxy          # or: pipx install mitmproxy
cd harness
uv venv .venv && VIRTUAL_ENV=.venv uv pip install -r requirements.txt
npm install                        # versions pinned exactly, see package.json

python3 probe.py --list            # which cases are installed
python3 probe.py                   # everything installed
python3 probe.py railway vercel    # named tools
```

Results land in `results/classification.json`, with per-stage events, exit codes and
captured output. Raw per-stage event logs are under `results/raw/` and are gitignored.

## What it does

Each tool runs through a fixed sequence of stages against a local intercepting proxy.
The verdict comes from what the proxy saw, not from the tool's exit code — a CLI that
prints an error may still have completed the handshake we care about, and one that
prints success may have gone around us.

| Stage | Setup | What it establishes |
|---|---|---|
| `null_proxy` | proxy points at a dead port | Whether the tool reads proxy config at all |
| `control_no_ca` | real proxy, no CA injected | A TLS rejection here is *good* — it proves the tool routes through the proxy and validates the chain, which is the Class 2 precondition |
| `ca:<VAR>` | real proxy + one CA variable | An intercepted request confirms that variable is the lever |
| `base_url:<VAR>` | no proxy, endpoint variable repointed locally | Contact with our listener confirms Class 1 |

Where a tool needs an opt-in before it reads proxy variables at all — Node's
`NODE_USE_ENV_PROXY` — the control and CA stages run twice, with and without it, so the
table can say which is required instead of guessing.

## Rules the harness follows

**Absence of evidence classifies downward.** A tool is promoted to Class 1 or 2 only on a
positive observation: an actual intercepted request, or actual contact with our listener.
Anything unobserved is recorded as Class 3 with `confidence: inconclusive`. A wrong Class 2
claim is worse than no claim — it means a tool quietly keeps using its real credential
while we report it as brokered.

**A redirect is proven by contact, not by decryption.** In a `base_url` stage no proxy is
configured, so the listener is unreachable except through the override. A TLS rejection
therefore still proves the redirect worked. This matters on macOS, where a Go CLI will
connect to our endpoint and then refuse our CA — a certificate-trust result, not an
endpoint-override result. Conflating the two would misclassify every Go tool.

**Credentials are placeholders, and even those are never written down.** The addon
records the *shape* of an authorization value — scheme, length, character class, and the
namespace prefix — never the value. That is what an adapter author needs and all they
need. The harness holds itself to the same rule as the relay.

**Negative results get the same scrutiny as positive ones.** `SSL_CERT_DIR` initially
failed everywhere because the harness pointed it at a directory containing a PEM rather
than an OpenSSL `c_rehash` layout. Fabricating incompatibility is as bad as fabricating
compatibility; the harness now builds `<subject_hash>.0` itself.

## Adding a tool

Append to `harness/cases.toml`:

```toml
[[tool]]
id = "example"
name = "Example CLI"
lang = "go"
probe_cmd = ["example", "whoami"]
upstream_hosts = ["api.example.com"]
env = { EXAMPLE_TOKEN = "ref_probe_example" }
ca_vars = ["SSL_CERT_FILE", "SSL_CERT_DIR"]
base_url_vars = [{ var = "EXAMPLE_API_URL", template = "http://localhost:{port}" }]
```

Pick a probe command that makes exactly one authenticated call and exits. If the tool
validates token format locally, shape the placeholder to get past that check — otherwise
the probe never reaches the network and the tool looks un-proxyable when it is not.

## Known gaps

- **Linux is not covered.** Everything here ran on macOS. Go's certificate behaviour
  differs on Linux, and Linux is where cloud agent sandboxes run. This harness needs to
  run in CI on Linux before the matrix publishes a Linux column.
- **One version per tool.** Class proved version-dependent at least once. Re-running on
  version bumps is the point of keeping this reproducible.
