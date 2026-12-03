/**
 * venomancer — static asset Worker with agentic request inspection.
 *
 * Dynamic requests are evaluated by the meepo-2 detection engine over a service
 * binding. Static assets, including media files, bypass inspection and are served
 * directly so large video requests and HTTP range requests are not delayed or blocked.
 */

const BODY_CAP = 256 * 1024;

/** Keep static subresources out of agent inspection; this includes media files. */
const INSPECT_ASSETS = false;

const ASSET_EXT =
  /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mov|m4v|ogv|mp3|m4a|aac|wav|ogg|flac)$/i;

function shouldInspect(request, url) {
  if (INSPECT_ASSETS) return true;
  if (request.method !== "GET" && request.method !== "HEAD") return true;
  if (url.pathname.startsWith("/api/")) return true;
  return !ASSET_EXT.test(url.pathname);
}

async function readBody(request) {
  if (request.method === "GET" || request.method === "HEAD") return "";

  // Reject oversized bodies from the header before buffering anything.
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > BODY_CAP) return "";

  try {
    const buf = await request.clone().arrayBuffer();
    if (buf.byteLength > BODY_CAP) return "";
    return new TextDecoder("utf-8", { fatal: false }).decode(buf);
  } catch {
    return "";
  }
}

function toHeaders(headers) {
  const out = {};
  headers.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

async function agenticHits(request, env, url) {
  const engine = env.MEEPO_2;
  if (!engine?.check) return [];

  const payload = {
    method: request.method,
    path: url.pathname,
    query: url.search.slice(1),
    host: url.hostname,
    headers: toHeaders(request.headers),
    body: await readBody(request),
    ip: request.headers.get("cf-connecting-ip") ?? "unknown",
    port: Number(url.port) || (url.protocol === "https:" ? 443 : 80),
  };

  const [result] = await Promise.allSettled([engine.check(payload)]);
  if (result.status === "rejected") {
    console.error("meepo-2 check failed", result.reason);
    return [];
  }
  return Array.isArray(result.value) ? result.value : [];
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (shouldInspect(request, url)) {
      try {
        const hits = await agenticHits(request, env, url);
        if (hits.some((h) => h.confidence === "high")) {
          return new Response("Forbidden", { status: 403 });
        }
      } catch (err) {
        // Never fail closed on engine errors — serve the asset.
        console.error("agentic inspection error", err);
      }
    }

    return env.ASSETS.fetch(request);
  },
};
