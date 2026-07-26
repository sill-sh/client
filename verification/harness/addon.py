"""mitmproxy addon that records classification evidence as JSONL.

One line per event. The consumer (probe.py) decides a tool's class from these lines
alone, so every line must be self-describing.

Credential discipline: this addon runs against real upstreams with placeholder tokens,
but it still never writes an authorization value to disk. It records the *shape* of the
value — scheme, length, character class — because that is what an adapter author needs
and it is all they need. This mirrors security invariant 2 ("never log credential
values"); the harness holds itself to the same rule as the relay.
"""

import json
import os
import re
import string
import time

from mitmproxy import ctx, http, tls

# Headers whose values may carry a credential. Matched case-insensitively.
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
    "private-token",
    "x-vercel-token",
    "fly-api-token",
}

# Query params that commonly carry a credential.
SENSITIVE_PARAMS = {"api_key", "apikey", "access_token", "token", "key", "auth"}

_EVENTS_PATH = os.environ.get("SILL_PROBE_EVENTS", "/tmp/sill-probe-events.jsonl")
_STAGE = os.environ.get("SILL_PROBE_STAGE", "unknown")


def _emit(event_type: str, **fields) -> None:
    record = {"ts": round(time.time(), 3), "stage": _STAGE, "event": event_type}
    record.update(fields)
    with open(_EVENTS_PATH, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def _charset(value: str) -> str:
    """Coarse character-class label for a credential value. Never the value itself."""
    if not value:
        return "empty"
    alphabet = set(value)
    if alphabet <= set(string.hexdigits):
        return "hex"
    if alphabet <= set(string.ascii_letters + string.digits + "-_"):
        return "base64url"
    if alphabet <= set(string.ascii_letters + string.digits + "+/="):
        return "base64"
    if alphabet <= set(string.ascii_letters + string.digits + "-_."):
        return "jwt-ish" if value.count(".") == 2 else "token-ish"
    return "mixed"


def _describe_secret(value: str) -> dict:
    """Shape of a credential-bearing value. Deliberately lossy.

    The one exception to "record nothing" is a short *prefix* when the value looks like a
    namespaced key (`sk_live_...`, `ref_...`). The prefix is what the relay keys on to
    locate handles, so an adapter author needs it, and by construction it is the public
    part of the token.
    """
    parts = value.split(" ", 1)
    if len(parts) == 2 and parts[0].isalpha():
        scheme, secret = parts[0], parts[1]
    else:
        scheme, secret = None, value

    prefix_match = re.match(r"^([A-Za-z]{2,10}[-_])", secret)
    return {
        "scheme": scheme,
        "prefix": prefix_match.group(1) if prefix_match else None,
        "length": len(secret),
        "charset": _charset(secret),
    }


def _summarize_headers(headers) -> dict:
    """Which headers carry credentials, and in what shape."""
    found = {}
    for name, value in headers.items():
        if name.lower() in SENSITIVE_HEADERS:
            found[name] = _describe_secret(value)
    return found


def _summarize_query(request: http.Request) -> dict:
    found = {}
    for name, value in request.query.items():
        if name.lower() in SENSITIVE_PARAMS:
            found[name] = _describe_secret(value)
    return found


# --- TLS lifecycle -----------------------------------------------------------------
# A client TLS failure against our CA is the single most informative event in the run:
# it proves the tool routed through the proxy *and* validated the chain, which is
# exactly the Class 2 precondition.


def tls_failed_client(data: tls.TlsData) -> None:
    _emit(
        "tls_failed_client",
        sni=data.context.client.sni or getattr(data.context.server, "address", [None])[0],
        host=_server_host(data),
        error=str(data.conn.error),
    )


def tls_established_client(data: tls.TlsData) -> None:
    _emit(
        "tls_established_client",
        sni=data.context.client.sni,
        host=_server_host(data),
    )


def _server_host(data: tls.TlsData):
    server = getattr(data.context, "server", None)
    if server is None or server.address is None:
        return None
    return server.address[0]


# --- HTTP --------------------------------------------------------------------------


def request(flow: http.HTTPFlow) -> None:
    _emit(
        "request",
        host=flow.request.pretty_host,
        port=flow.request.port,
        scheme=flow.request.scheme,
        method=flow.request.method,
        path=flow.request.path.split("?", 1)[0],
        http_version=flow.request.http_version,
        auth_headers=_summarize_headers(flow.request.headers),
        auth_query=_summarize_query(flow.request),
        header_names=sorted(flow.request.headers.keys()),
    )


def response(flow: http.HTTPFlow) -> None:
    _emit(
        "response",
        host=flow.request.pretty_host,
        method=flow.request.method,
        path=flow.request.path.split("?", 1)[0],
        status=flow.response.status_code,
        content_length=len(flow.response.content or b""),
        content_type=flow.response.headers.get("content-type"),
    )


def error(flow: http.HTTPFlow) -> None:
    _emit("flow_error", host=flow.request.pretty_host if flow.request else None,
          error=str(flow.error))


def running() -> None:
    _emit("proxy_ready", listen_port=ctx.options.listen_port, mode=list(ctx.options.mode))
