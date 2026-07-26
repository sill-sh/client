"""Make one authenticated request with an official SDK and report how it failed.

Called with the SDK name as argv[1]. The API key is a placeholder, so a well-formed
run ends in a 401 from the real provider — which is the result we want. The interesting
signal is *which* error comes back:

    APIStatusError / AuthenticationError  the TLS handshake succeeded and we reached an
                                          upstream. Substitution is possible here.
    APIConnectionError                    the chain was rejected. Either the CA was not
                                          injected or this stack cannot be intercepted.

Exit code is always 0; the harness classifies from the proxy's view, not from ours.
"""

import os
import sys

PLACEHOLDER = "ref_probe_00000000"


def probe_openai() -> None:
    from openai import OpenAI

    client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY", PLACEHOLDER),
                    max_retries=0, timeout=20.0)
    client.models.list()


def probe_anthropic() -> None:
    from anthropic import Anthropic

    client = Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", PLACEHOLDER),
                       max_retries=0, timeout=20.0)
    client.models.list()


def probe_requests() -> None:
    import requests

    requests.get("https://api.github.com/meta", timeout=20)


def probe_httpx() -> None:
    import httpx

    httpx.get("https://api.github.com/meta", timeout=20)


PROBES = {
    "openai": probe_openai,
    "anthropic": probe_anthropic,
    "requests": probe_requests,
    "httpx": probe_httpx,
}


def main() -> int:
    name = sys.argv[1]
    try:
        PROBES[name]()
        print(f"{name}: request completed")
    except Exception as exc:  # noqa: BLE001 - the exception type is the observation
        print(f"{name}: {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
