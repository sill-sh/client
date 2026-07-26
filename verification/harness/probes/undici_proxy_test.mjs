// Isolate: does undici's ProxyAgent honor NODE_EXTRA_CA_CERTS for the tunneled TLS?
import { ProxyAgent, Agent, setGlobalDispatcher } from "undici";
const proxy = process.argv[2];
const mode  = process.argv[3];
if (mode === "proxyagent") setGlobalDispatcher(new ProxyAgent(proxy));
try {
  const r = await fetch("https://api.github.com/meta", { signal: AbortSignal.timeout(15000) });
  console.log(`${mode}: OK status=${r.status}`);
} catch (e) {
  console.log(`${mode}: ${e.constructor.name}: ${e.message} | cause=${e.cause?.code ?? e.cause?.message ?? "none"}`);
}
