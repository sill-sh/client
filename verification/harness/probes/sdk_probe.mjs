// Node counterpart to sdk_probe.py. See that file for what the error types mean.
//
// Node is the interesting case: undici — which backs global fetch and therefore both
// of these SDKs — does not read HTTPS_PROXY on its own. Node 24 added NODE_USE_ENV_PROXY
// to opt in. The harness runs this script with and without that flag so the matrix can
// say which is required rather than guessing.

const PLACEHOLDER = "ref_probe_00000000";
const name = process.argv[2];

async function probeOpenAI() {
  const { default: OpenAI } = await import("openai");
  const client = new OpenAI({
    apiKey: process.env.OPENAI_API_KEY ?? PLACEHOLDER,
    maxRetries: 0,
    timeout: 20000,
  });
  await client.models.list();
}

async function probeAnthropic() {
  const { default: Anthropic } = await import("@anthropic-ai/sdk");
  const client = new Anthropic({
    apiKey: process.env.ANTHROPIC_API_KEY ?? PLACEHOLDER,
    maxRetries: 0,
    timeout: 20000,
  });
  await client.models.list();
}

async function probeFetch() {
  await fetch("https://api.github.com/meta", { signal: AbortSignal.timeout(20000) });
}

const probes = { openai: probeOpenAI, anthropic: probeAnthropic, fetch: probeFetch };

try {
  await probes[name]();
  console.log(`${name}: request completed`);
} catch (err) {
  const cause = err?.cause ? ` cause=${err.cause.code ?? err.cause.message}` : "";
  console.log(`${name}: ${err?.constructor?.name}: ${err?.message}${cause}`);
}
