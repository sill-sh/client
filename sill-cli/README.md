# sill

Find out which of your CLIs can be brokered, and which will keep using their real
credential no matter what you configure.

```sh
curl -fsSL https://sill.sh/install.sh | sh
brew install sill-sh/tap/sill
cargo install sill
```

No account. No signup. `doctor` is useful on its own.

If you would rather read the install script before piping it into a shell — which is the
right instinct — `curl -fsSL https://sill.sh/install.sh` prints it, and the top of it lists everything it does in
order. It never uses sudo, and it refuses to install a binary it cannot verify against the
published checksums rather than skipping the check.

**What those checks are worth, stated plainly.** The checksum proves the tarball matches
the published `SHA256SUMS` — a corrupted or swapped asset is caught. On its own that does
not prove the release is ours, since the checksums come from the same release as the
tarball.

The build attestation is what closes that. It is signed by GitHub's identity for the
workflow that produced the artifact and recorded in a public transparency log, so it ties
the file to this repository and that workflow rather than to a file published beside it.
Checking it needs the GitHub CLI, so the installer attempts it when available and reports
which of the two checks actually happened rather than implying both.

```sh
# Refuse to install unless provenance verifies.
curl -fsSL https://sill.sh/install.sh | SILL_REQUIRE_PROVENANCE=1 sh

# Or check any artifact by hand.
gh attestation verify <tarball> --repo sill-sh/client
```

```
Environment
  platform     macos (aarch64)
  node         26.5.0

Tools found
    ok   flyctl         0.4.74     class 1  base-URL override
  BYPASS GitHub CLI     2.87.3     class 3  cannot be brokered — call the API directly
         GH_HOST takes a bare hostname and cannot carry the session
         credential, and no CA variable works for go on macos.
         Call api.github.com directly instead.
    ok   Railway CLI    5.26.1     class 2  proxy + CA injection
  BYPASS Vercel CLI     57.0.0     class 3  cannot be brokered — call the API directly
         Vercel builds its proxy dispatcher from a bundled undici 6 and hands
         it to globalThis.fetch, which is undici 7 on Node 25+. No socket is
         opened and every request fails with `TypeError: fetch failed`.
         Call api.vercel.com directly instead.
```

## Why the third case matters most

A tool that ignores both base-URL and proxy configuration does not fail loudly. It keeps
using its real credential and everything appears to work — and nothing detects that at
runtime. That is the failure this exists to surface, *before* credentials are pasted
anywhere.

So `doctor` emits **no configuration at all** for a tool it cannot broker. Variables that
look plausible but do not work are worse than none: they produce exactly the silent bypass
the report is for.

## Class is not a fixed property of a tool

It depends on the TLS stack *and* what is underneath it. The catalogue encodes both:

- **Vercel CLI** is interceptable on Node 22 and 24 and dead on Node 26
- **`gh`** can be brokered on Linux and not on macOS, because Go delegates certificate
  verification to Security.framework and no variable changes that
- **`httpx`** and **`requests`** honour completely disjoint CA variables

Every classification was measured against a real client through an intercepting proxy —
never read from documentation. That is how the catalogue caught a documented flyctl
variable that does not exist.

## Commands

| | |
|---|---|
| `sill doctor` | Classify what is installed and print the environment that brokers it |
| `sill ca` | Fetch the CA the proxy path needs and print the variables that make tools read it |
| `sill catalog` | Everything the catalogue knows, installed or not |

## `sill ca` prints a battery, not one variable

Because one variable is not enough. `httpx` reads only `SSL_CERT_FILE`; `requests` reads
only `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE`; neither reads the other's. Setting one
configures half a Python dependency tree and the failure looks like a bad certificate
rather than a missing variable.

`SSL_CERT_DIR` is deliberately absent — it names a `c_rehash` directory rather than a
file, and it measured as ineffective for every tool tested even when given one.

## Licence

MIT. The compatibility catalogue lives in
[sill-sh/client](https://github.com/sill-sh/client); corrections welcome, especially ones
that contradict us.
