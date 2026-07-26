#!/usr/bin/env python3
"""Classify a CLI or SDK by how its HTTP/TLS stack can be redirected.

Class is a property of the client's TLS stack, not of the vendor. This harness decides
it by observation rather than by reading release notes:

  1  honors a base-URL override        -> rewrite the endpoint. No proxy, no CA
  2  honors an injected CA bundle      -> HTTPS_PROXY + a CA PEM the agent writes
  3  compiled-in roots or pinning      -> un-interceptable; bypass the CLI
  ?  inconclusive                      -> treated as 3. We never guess upward.

Rule: a tool is only promoted to Class 1 or 2 on a *positive* observation — an actual
intercepted request. Absence of evidence classifies down, never up, because a wrong
Class 2 claim means a tool silently keeps using its real credential while we report it
as brokered.

Stages per tool
---------------
  null_proxy        HTTPS_PROXY points at a dead port. If the command still succeeds
                    the tool ignored proxy configuration entirely — the silent-bypass
                    case that `doctor` exists to catch.
  control_no_ca     Real proxy, no CA injected. A TLS rejection here is *good news*:
                    it proves the tool routes through the proxy and validates the
                    chain, which is the precondition for Class 2.
  ca:<VAR>          Real proxy plus one candidate CA env var. An intercepted request
                    confirms that variable is the lever.
  base_url:<VAR>    No proxy. Endpoint env var repointed at a local listener. An
                    intercepted request confirms Class 1.

Usage:
    python3 probe.py                 # every tool in cases.toml that is installed
    python3 probe.py railway gh      # named tools only
    python3 probe.py --list          # what is installed and what is missing
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass, field, asdict
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
VERIFICATION_DIR = HARNESS_DIR.parent
CA_DIR = VERIFICATION_DIR / ".ca"
RAW_DIR = VERIFICATION_DIR / "results" / "raw"
RESULTS_PATH = VERIFICATION_DIR / "results" / "classification.json"
CASES_PATH = HARNESS_DIR / "cases.toml"
CA_PEM = CA_DIR / "mitmproxy-ca-cert.pem"
# SSL_CERT_DIR expects OpenSSL's c_rehash layout — certificates named by subject hash.
# Pointing it at a directory that merely contains a PEM produces a false negative, so
# the harness builds the hashed layout itself.
CA_HASH_DIR = CA_DIR / "certdir"

# Cleared before every stage so a stray value in the developer's shell cannot make a
# tool look more cooperative than it is.
PROXY_VARS = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy",
              "https_proxy", "all_proxy", "no_proxy"]
CA_VARS = ["SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
           "CURL_CA_BUNDLE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "CARGO_HTTP_CAINFO",
           "NODE_TLS_REJECT_UNAUTHORIZED", "DENO_CERT", "BUN_CONFIG_CA_BUNDLE_PATH"]

COMMAND_TIMEOUT = 60
PROXY_BOOT_TIMEOUT = 25


@dataclass
class StageResult:
    stage: str
    env_applied: dict[str, str]
    command: list[str]
    exit_code: int | None
    timed_out: bool
    stdout_tail: str
    stderr_tail: str
    events: list[dict] = field(default_factory=list)

    # Derived
    intercepted_hosts: list[str] = field(default_factory=list)
    tls_rejected_hosts: list[str] = field(default_factory=list)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def mitmdump_bin() -> str:
    found = shutil.which("mitmdump") or str(Path.home() / ".local/bin/mitmdump")
    if not Path(found).exists():
        sys.exit("mitmdump not found. Install with: uv tool install mitmproxy")
    return found


def ensure_ca() -> Path:
    """Generate the harness CA once. Regenerating invalidates prior runs, so we reuse."""
    if CA_PEM.exists():
        return CA_PEM
    CA_DIR.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [mitmdump_bin(), "--set", f"confdir={CA_DIR}", "--listen-port", str(free_port())],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(PROXY_BOOT_TIMEOUT * 4):
            if CA_PEM.exists():
                break
            time.sleep(0.25)
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)
    if not CA_PEM.exists():
        sys.exit("Failed to generate harness CA")
    build_hash_dir()
    return CA_PEM


def build_hash_dir() -> None:
    """Lay the CA out the way OpenSSL's SSL_CERT_DIR lookup expects: <subject_hash>.0."""
    CA_HASH_DIR.mkdir(parents=True, exist_ok=True)
    subject_hash = subprocess.run(
        ["openssl", "x509", "-hash", "-noout", "-in", str(CA_PEM)],
        capture_output=True, check=True,
    ).stdout.decode().strip()
    target = CA_HASH_DIR / f"{subject_hash}.0"
    if not target.exists():
        target.write_bytes(CA_PEM.read_bytes())


def base_env() -> dict[str, str]:
    env = dict(os.environ)
    for var in PROXY_VARS + CA_VARS:
        env.pop(var, None)
    # Keep runs comparable and non-interactive.
    env["NO_COLOR"] = "1"
    env["CI"] = "1"
    return env


def start_proxy(port: int, events_path: Path, stage: str, reverse_to: str | None):
    args = [mitmdump_bin(), "--set", f"confdir={CA_DIR}", "--listen-port", str(port),
            "-s", str(HARNESS_DIR / "addon.py"), "--set", "flow_detail=0", "-q"]
    if reverse_to:
        args += ["--mode", f"reverse:{reverse_to}"]

    env = dict(os.environ)
    env["SILL_PROBE_EVENTS"] = str(events_path)
    env["SILL_PROBE_STAGE"] = stage
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)

    deadline = time.time() + PROXY_BOOT_TIMEOUT
    while time.time() < deadline:
        if events_path.exists() and "proxy_ready" in events_path.read_text():
            return proc
        if proc.poll() is not None:
            out = proc.stdout.read().decode(errors="replace") if proc.stdout else ""
            raise RuntimeError(f"mitmdump exited during boot: {out[-800:]}")
        time.sleep(0.2)
    proc.kill()
    raise RuntimeError("mitmdump did not become ready")


def stop_proxy(proc) -> None:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def read_events(events_path: Path) -> list[dict]:
    if not events_path.exists():
        return []
    events = []
    for line in events_path.read_text().splitlines():
        line = line.strip()
        if line:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return events


def run_stage(tool: dict, stage: str, stage_env: dict[str, str],
              reverse_to: str | None = None, port: int | None = None) -> StageResult:
    events_path = RAW_DIR / f"{tool['id']}.{stage.replace(':', '_')}.jsonl"
    events_path.parent.mkdir(parents=True, exist_ok=True)
    events_path.unlink(missing_ok=True)

    proxy = None
    if port is not None:
        proxy = start_proxy(port, events_path, stage, reverse_to)

    env = base_env()
    env.update(tool.get("env", {}))
    env.update(shaped_env(tool))
    env.update(stage_env)

    command = tool["probe_cmd"]
    exit_code, timed_out, stdout, stderr = None, False, "", ""
    try:
        completed = subprocess.run(
            command, env=env, capture_output=True, timeout=COMMAND_TIMEOUT,
            cwd=tool.get("cwd", str(HARNESS_DIR)),
        )
        exit_code = completed.returncode
        stdout = completed.stdout.decode(errors="replace")
        stderr = completed.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = (exc.stdout or b"").decode(errors="replace")
        stderr = (exc.stderr or b"").decode(errors="replace")
    except FileNotFoundError as exc:
        stderr = f"command not found: {exc}"
    finally:
        if proxy:
            time.sleep(0.6)  # let in-flight flows land in the log
            stop_proxy(proxy)

    events = read_events(events_path)
    result = StageResult(
        stage=stage,
        env_applied={k: v for k, v in stage_env.items()},
        command=command,
        exit_code=exit_code,
        timed_out=timed_out,
        stdout_tail=stdout[-1500:],
        stderr_tail=stderr[-1500:],
        events=events,
    )
    result.intercepted_hosts = sorted({
        e["host"] for e in events if e["event"] == "request" and e.get("host")
    })
    result.tls_rejected_hosts = sorted({
        e["host"] or e.get("sni") for e in events
        if e["event"] == "tls_failed_client" and (e.get("host") or e.get("sni"))
    })
    return result


# Some CLIs validate a token's format locally and never open a socket if it is wrong, so a
# probe needs a correctly *shaped* placeholder. Generating it here rather than storing it
# means nothing in this repository looks like a credential to a scanner — or to a
# contributor reading it as an example.
SHAPES = {
    "sbp_hex40": lambda: "sbp_" + "".join(f"{b:02x}" for b in os.urandom(20)),
}


def shaped_env(tool: dict) -> dict[str, str]:
    return {
        name: SHAPES[shape]()
        for name, shape in tool.get("env_shaped", {}).items()
    }


def hit_upstream(result: StageResult, tool: dict) -> bool:
    """Did we intercept a request to a host this tool is supposed to talk to?"""
    wanted = set(tool.get("upstream_hosts", []))
    return bool(wanted & set(result.intercepted_hosts))


def redirect_observed(result: StageResult) -> bool:
    """Did the endpoint override actually repoint the client at our listener?

    No proxy is configured during a base_url stage, so the listener is unreachable
    except via the override. Any client contact at all therefore proves the redirect —
    including a TLS rejection. That distinction matters on macOS, where a Go CLI will
    connect to our endpoint and then refuse our CA (golang/go#37907). Refusing the cert
    is a *CA-trust* result, not an endpoint-override result, and conflating the two
    would misclassify every Go tool as Class 3 on this platform. In production the
    endpoint presents a genuine publicly-trusted certificate and the question does not
    arise.
    """
    return any(e["event"] != "proxy_ready" for e in result.events)


def probe_tool(tool: dict) -> dict:
    print(f"\n=== {tool['name']} ({tool['id']}) ===", flush=True)
    stages: list[StageResult] = []

    # --- null_proxy: does this tool honor proxy configuration at all? --------------
    dead = f"http://127.0.0.1:{free_port()}"
    null_env = {v: dead for v in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                                  "http_proxy", "https_proxy", "all_proxy")}
    print("  null_proxy ...", end=" ", flush=True)
    null_stage = run_stage(tool, "null_proxy", null_env)
    stages.append(null_stage)
    print(f"exit={null_stage.exit_code}", flush=True)

    # --- control + ca stages, once per proxy variant -------------------------------
    # Some stacks need an opt-in before they read proxy env vars at all: Node's undici
    # ignores HTTPS_PROXY unless NODE_USE_ENV_PROXY is set (Node >= 24). Running both
    # variants separates "cannot be proxied" from "must be told to read the proxy",
    # which are very different rows in the compatibility matrix.
    variants: list[tuple[str, dict[str, str]]] = [("", {})]
    if tool.get("extra_proxy_env"):
        label = "+" + "+".join(sorted(tool["extra_proxy_env"]))
        variants.append((label, dict(tool["extra_proxy_env"])))

    control = None
    working_ca_vars: list[str] = []
    proxy_opt_in_required = False

    for suffix, extra in variants:
        port = free_port()
        proxy_env = {v: f"http://127.0.0.1:{port}" for v in
                     ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                      "http_proxy", "https_proxy", "all_proxy")}
        proxy_env.update(extra)
        name = f"control_no_ca{suffix}"
        print(f"  {name} ...", end=" ", flush=True)
        stage = run_stage(tool, name, proxy_env, port=port)
        stages.append(stage)
        print(f"tls_rejected={stage.tls_rejected_hosts or '-'} "
              f"intercepted={stage.intercepted_hosts or '-'}", flush=True)

        honors = bool(stage.tls_rejected_hosts or stage.intercepted_hosts)
        if control is None or (honors and not (control.tls_rejected_hosts
                                               or control.intercepted_hosts)):
            if control is not None and honors:
                proxy_opt_in_required = True
            control = stage

        if not honors:
            continue  # no point offering a CA to a stack that never reached the proxy

        for var in tool.get("ca_vars", []):
            port = free_port()
            env = {v: f"http://127.0.0.1:{port}" for v in
                   ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                    "http_proxy", "https_proxy", "all_proxy")}
            env.update(extra)
            env[var] = str(CA_HASH_DIR) if var == "SSL_CERT_DIR" else str(CA_PEM)
            print(f"  ca:{var}{suffix} ...", end=" ", flush=True)
            ca_stage = run_stage(tool, f"ca:{var}{suffix}", env, port=port)
            stages.append(ca_stage)
            ok = hit_upstream(ca_stage, tool)
            if ok and var not in working_ca_vars:
                working_ca_vars.append(var + suffix)
            print("INTERCEPTED" if ok else
                  f"no (tls_rejected={ca_stage.tls_rejected_hosts or '-'})", flush=True)

    # --- base_url:<VAR>: endpoint override, no proxy ------------------------------
    working_base_url_vars = []
    for spec in tool.get("base_url_vars", []):
        var, template = spec["var"], spec["template"]
        port = free_port()
        upstream = tool["upstream_hosts"][0]
        env = {var: template.format(port=port)}
        # https templates need the CA trusted for the local listener's cert.
        if template.startswith("https") and tool.get("ca_vars"):
            env[tool["ca_vars"][0]] = str(CA_PEM)
        print(f"  base_url:{var} ...", end=" ", flush=True)
        stage = run_stage(tool, f"base_url:{var}", env,
                          reverse_to=f"https://{upstream}", port=port)
        stages.append(stage)
        ok = redirect_observed(stage)
        if ok:
            working_base_url_vars.append(var)
        decoded = " (request decoded)" if stage.intercepted_hosts else " (TLS refused, redirect proven)"
        print(f"REDIRECTED{decoded}" if ok else "no", flush=True)

    verdict = classify(tool, control, working_ca_vars, working_base_url_vars)
    verdict["proxy_opt_in_required"] = proxy_opt_in_required
    print(f"  -> class {verdict['tls_class']}  ({verdict['mechanism']})", flush=True)

    return {
        "id": tool["id"],
        "name": tool["name"],
        "lang": tool.get("lang"),
        "tls_stack": tool.get("tls_stack"),
        "version": tool_version(tool),
        "upstream_hosts": tool.get("upstream_hosts", []),
        # A caveat the stages cannot express — e.g. a verdict that holds only under a
        # particular runtime version. Downstream consumers (`doctor`) must see this, so
        # it travels with the machine-readable result rather than living only in prose.
        "notes": tool.get("notes"),
        **verdict,
        "stages": [asdict(s) for s in stages],
    }


def classify(tool: dict, control: StageResult, ca_vars: list[str],
             base_url_vars: list[str]) -> dict:
    honors_proxy = bool(control.tls_rejected_hosts or control.intercepted_hosts)

    if base_url_vars:
        return {
            "tls_class": 1,
            "mechanism": f"base-URL override via {base_url_vars[0]}",
            "working_base_url_vars": base_url_vars,
            "working_ca_vars": ca_vars,
            "honors_proxy_env": honors_proxy,
            "confidence": "confirmed",
        }
    if ca_vars:
        return {
            "tls_class": 2,
            "mechanism": f"HTTPS_PROXY + CA injection via {ca_vars[0]}",
            "working_base_url_vars": [],
            "working_ca_vars": ca_vars,
            "honors_proxy_env": honors_proxy,
            "confidence": "confirmed",
        }
    if honors_proxy:
        # Routed through the proxy and refused every CA we offered: pinned or
        # compiled-in roots. This is the one negative result we state confidently,
        # because the tool actively rejected us rather than ignoring us.
        return {
            "tls_class": 3,
            "mechanism": "un-interceptable — bypass the CLI, call the API directly",
            "working_base_url_vars": [],
            "working_ca_vars": [],
            "honors_proxy_env": True,
            "confidence": "confirmed",
        }
    return {
        "tls_class": 3,
        "mechanism": "no observation — treated as bypass-only",
        "working_base_url_vars": [],
        "working_ca_vars": [],
        "honors_proxy_env": False,
        "confidence": "inconclusive",
    }


def tool_version(tool: dict) -> str | None:
    cmd = tool.get("version_cmd")
    if not cmd:
        return None
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=30, env=base_env())
        text = (out.stdout or out.stderr).decode(errors="replace").strip()
        return text.splitlines()[0] if text else None
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None


def load_cases() -> list[dict]:
    with open(CASES_PATH, "rb") as fh:
        return tomllib.load(fh)["tool"]


def is_installed(tool: dict) -> bool:
    binary = tool["probe_cmd"][0]
    if shutil.which(binary):
        return True
    return (HARNESS_DIR / binary).exists()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("tools", nargs="*", help="tool ids; default is all installed")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()

    cases = load_cases()
    if args.list:
        for tool in cases:
            mark = "installed" if is_installed(tool) else "MISSING"
            print(f"  {tool['id']:<14} {mark:<10} {tool['name']}")
        return 0

    selected = [t for t in cases if not args.tools or t["id"] in args.tools]
    missing = [t["id"] for t in selected if not is_installed(t)]
    runnable = [t for t in selected if is_installed(t)]
    if missing:
        print(f"skipping (not installed): {', '.join(missing)}")

    ensure_ca()
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    results = []
    for tool in runnable:
        try:
            results.append(probe_tool(tool))
        except Exception as exc:  # a harness failure must not look like a tool verdict
            print(f"  !! harness error: {exc}", flush=True)
            results.append({"id": tool["id"], "name": tool["name"],
                            "tls_class": None, "confidence": "harness_error",
                            "error": str(exc)})

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    existing = {}
    if RESULTS_PATH.exists():
        existing = {r["id"]: r for r in json.loads(RESULTS_PATH.read_text())["tools"]}
    for record in results:
        existing[record["id"]] = record
    RESULTS_PATH.write_text(json.dumps(
        {"ca_fingerprint_note": "regenerated per machine; see README",
         "tools": sorted(existing.values(), key=lambda r: r["id"])},
        indent=2) + "\n")

    print(f"\nWrote {RESULTS_PATH.relative_to(VERIFICATION_DIR.parent.parent)}")
    print(f"{'tool':<14} {'class':<6} {'confidence':<14} mechanism")
    for record in sorted(existing.values(), key=lambda r: r["id"]):
        print(f"{record['id']:<14} {str(record.get('tls_class')):<6} "
              f"{record.get('confidence', ''):<14} {record.get('mechanism', '')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
