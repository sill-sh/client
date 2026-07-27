# Adapter format

An adapter answers two questions about one upstream:

1. **Where does the credential live in a request?** So the relay knows what to replace.
2. **What must never come back out in a response?** So a credential the provider echoes
   never reaches the agent.

Everything else — path, method, body, headers — is forwarded untouched. An adapter is not
a description of an API; it is a description of where that API keeps its key.

The format is published and contributable. Adding an upstream should not require us.

```toml
schema_version = 1

[adapter.railway]
upstream = "backboard.railway.com"
class = 2

[[adapter.railway.auth]]
location = "header"
name = "authorization"
scheme = "Bearer"

[adapter.railway.response]
redact = ["$.data.token"]
streaming = "redact"
```

## Fields

### `[adapter.<name>]`

| Field | Required | Meaning |
|---|---|---|
| `upstream` | yes | Bare hostname. No scheme, no path, no port |
| `description` | no | Human-readable, shown in the dashboard |
| `class` | no | Client class from the compatibility matrix. Informational — `doctor` uses it to explain a mechanism, never to choose one |
| `protocol` | no | What the upstream speaks: `http` (default), `graphql`, `grpc`, `jsonrpc` |
| `preserve_headers` | no | Headers to forward verbatim that normalisation might otherwise drop |

`upstream` is a hostname because the client's own path is forwarded unchanged. Allowing a
path here would create two places that can set one, and an ambiguity about which wins.

`protocol` is a property of the API, not of any policy written against it — Railway's
Backboard is GraphQL whether or not anyone has restricted what an agent may do with it. It
belongs here because it is a published, contributed fact about an upstream, and because
without it every request to a GraphQL API is `POST /graphql` and method-and-path say
nothing about what the request does.

### `[[adapter.<name>.auth]]`

Every place a credential may be carried. Repeat the block for each.

| Field | Required | Meaning |
|---|---|---|
| `location` | yes | `header`, `query`, or `json_body` |
| `name` | yes | Header name, query parameter, or a slot path for `json_body` |
| `scheme` | no | Prefix before the credential — `Bearer`, `Token`, `Basic` |

**Omitting `scheme` is meaningful, not lazy.** It says the raw value *is* the credential.
Anthropic reads `x-api-key` bare; Linear sends API keys with no prefix but OAuth tokens
with `Bearer`. Getting this wrong produces a 401 that reads as a bad credential rather
than a bad adapter, and costs somebody an afternoon.

Declare every slot the provider accepts. A handle that arrives in an undeclared slot is
**rejected**, not forwarded — substituting into a slot the upstream does not read would
send the credential nowhere useful, and forwarding the handle unchanged would leak it to
the provider.

### `[adapter.<name>.response]`

| Field | Default | Meaning |
|---|---|---|
| `redact` | `[]` | Slot paths holding credential material to replace |
| `streaming` | `"redact"` | `redact` or `unsupported` |

Two redaction mechanisms run, and they cover different failures:

**Value redaction** is automatic and needs no configuration. The credential the relay
substituted is replaced with the handle it came from, anywhere it appears, in any format.
This is what catches an API quoting your key back in a 401 body.

**Slot redaction** is what `redact` configures. It replaces whatever sits at a declared
path, which is the only way to catch a credential the relay has *never seen* — one the
upstream minted and returned in the response. Value redaction cannot recognise those
bytes; you know where they land.

Set `streaming = "unsupported"` only if redaction genuinely cannot be guaranteed for an
upstream. The relay then refuses to stream it rather than passing bytes it has not
inspected. It should be rare: streamed bodies are handled with a boundary-overlap window,
so a credential split across chunks is still caught.

### `[[adapter.<name>.capture]]`

Where a response hands back a credential that did not exist before. Repeat for each.

| Field | Required | Meaning |
|---|---|---|
| `path` | yes | Slot path to the value, in the grammar below |
| `adapter` | yes | The adapter the captured credential will be **used** with |
| `label` | yes | What to call it where a person will read it |

```toml
[[adapter.supabase.capture]]
path = "$.service_role_key"
adapter = "supabase-data"
label = "Supabase service role key"
```

An agent that asks a provider for a new API key receives a real one in the response. It
has never been seen before, so nothing can recognise it and redaction cannot help. A
capture says where it will be: the relay lifts the value out, takes custody of it, and
writes a handle in its place. The agent receives `ref_…` where the secret was and can pass
that handle straight into the next call, where substitution puts the real value back.

`adapter` is usually **not** the adapter declaring the capture. A Supabase service-role key
is issued by the management API and then spent against the project's own host, so filing it
under its minter would broker it to the wrong upstream. The named adapter must exist in the
same file; parsing fails otherwise, because the alternative is discovering it while holding
a freshly captured secret with nowhere to put it.

There is no request matcher, deliberately: a capture fires when its `path` is present in a
response body and not otherwise. A response without that field is not one worth capturing
from, so scoping by method and path as well would be a second place to get a rule wrong for
no benefit.

**Declaring a capture does not enable it.** Whether a given request may take custody of a
credential is a scope decision, and the default is no — being allowed to call an endpoint is
not being allowed to mint a durable credential in someone's account.

## Slot paths

A restricted address grammar, deliberately **not** JSONPath:

```
path    := "$" segment+
segment := "." name | "[" index "]"
```

`$.data.token` and `$.items[0].secret` are valid. `$..token`, `$.items[*]` and
`$.items[?(@.x)]` are **errors**, not silent no-ops.

That strictness is the point. A partial JSONPath implementation is the worst outcome
available: a filter parses, matches nothing, and the credential it was meant to redact is
returned to the agent while the adapter appears configured. A grammar that rejects
everything it does not fully implement cannot fail that way.

## Contributing an adapter

1. Add a `.toml` file here.
2. Confirm the auth shape by observation, not documentation. The verification harness in
   `../verification/` records exactly which header or parameter a real client sends, and
   provider docs are wrong often enough to matter — M0 found a documented flyctl variable
   that does not exist in the source.
3. Only declare a `redact` path you have seen carry credential material. An invented path
   is harmless at runtime but implies a verification that did not happen.
4. `cargo test -p sill-adapter` — every shipped adapter is parsed and validated in CI.

Unknown fields are rejected. A misspelled `redact` would otherwise silently disable
response redaction, and the adapter would look like it was enforcing something it was not.
