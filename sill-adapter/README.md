# sill-adapter

The [Sill](https://sill.sh) adapter format: where a credential lives in a request, and
what must never come back out in a response.

An adapter describes one upstream. It does not describe an API — it describes where that
API keeps its key, so a relay can substitute a real credential for an opaque handle at the
network edge and scrub the credential out of anything the provider echoes back.

```toml
schema_version = 1

[adapter.railway]
upstream = "backboard.railway.com"

[[adapter.railway.auth]]
location = "header"
name = "authorization"
scheme = "Bearer"

[adapter.railway.response]
redact = ["$.data.token"]
```

```rust
use sill_adapter::AdapterFile;

let file = AdapterFile::parse(source)?;
let railway = &file.adapters["railway"];
assert_eq!(railway.upstream, "backboard.railway.com");
```

## The parser is strict on purpose

Unknown fields are rejected. A misspelled `redact` key that parsed successfully would
silently disable response redaction, and the adapter would look like it was enforcing
something it was not — a failure indistinguishable from working until an incident.

Slot paths (`$.data.token`) are a deliberately small grammar rather than JSONPath.
`$..token` and `$.items[*]` are errors, not silent no-ops, because a filter that parses
and matches nothing is the worst available outcome: the credential it was meant to redact
is returned while the adapter appears configured.

## Licence

MIT. The format is published and contributable — adding an upstream should not require us.
