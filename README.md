# Sill — client

MIT-licensed, no account required, useful on its own.

This is the public half of [Sill](https://sill.sh). It holds the things that run on your
machine and the things anyone should be able to check for themselves.

| | |
|---|---|
| **[Compatibility matrix](verification/COMPATIBILITY.md)** | Which CLIs and SDKs can have their API endpoint redirected or their TLS intercepted, and exactly which environment variable does it |
| **[Verification harness](verification/README.md)** | How those results were measured, and how to reproduce them |
| **[`sill` CLI](sill-cli/)** | `sill doctor` — classify the tools on your machine and print the environment that brokers them |
| **[Adapter format](adapters/README.md)** | Where a credential lives in a request, and what must never come back out |
| **[`sill-adapter`](sill-adapter/)** | The adapter parser, as a crate |

## Why the matrix exists

Nobody publishes one. If you have ever wanted to know whether the Vercel CLI honours a
custom endpoint, or why `SSL_CERT_FILE` silently does nothing for a Go binary on macOS,
the answer is somewhere in a GitHub issue from 2021.

Every row is **measured, not inferred** — an intercepting proxy observed a real request
from a real client, or the row does not exist. Some of what that turned up:

- The **Vercel CLI** is interceptable on Node 22 and 24 and **broken on Node 26**. It
  builds a proxy dispatcher from its bundled undici 6 and hands it to `globalThis.fetch`,
  which is undici 7 there. Class is a property of the TLS stack *and its runtime version*.
- **flyctl** has no `FLY_API_HOSTNAME`. The variable is `FLY_API_BASE_URL`, and a deploy
  spans four separately overridable endpoints.
- The **Supabase CLI** is a Bun binary, not Go — which is why it honours `SSL_CERT_FILE`
  on macOS where Go CLIs do not.
- **httpx** and **requests** honour completely **disjoint** CA variables. Neither reads
  the other's. If you are setting one variable, you are configuring half your dependency
  tree.

Corrections welcome, especially ones that contradict us. Rerun the harness and send the
output.

## Known gaps

Stated plainly, because a compatibility table nobody can check is marketing.

- **Every result is from macOS.** Go's certificate handling differs on Linux, and Linux is
  where cloud agent sandboxes actually run. The Linux column stays source-derived until
  the harness runs there in CI.
- **One version per tool.** Class proved version-dependent at least once, so a row is a
  claim about the version in the table, not about the tool forever.
- **Absence of evidence classifies downward.** Where a tool could not be observed the
  harness records the most restrictive class, never a guess.

## Licence

MIT. The relay and scope engine are BSL and live elsewhere — see
[sill.sh](https://sill.sh) for why the split, stated honestly.
