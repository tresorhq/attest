/**
 * createAttestedFetch tests using injected `fetchImpl` + `spkiExtractor`.
 * Avoids real network/TLS; covers the orchestration layer.
 */

import { describe, expect, it } from "vitest";

import { createAttestedFetch } from "../src/index.js";

import {
  buildChain,
  buildSnpReport,
  envelopeDict,
  setupRelease,
  SPKI_HEX,
  TRUST_BUNDLE_URL,
} from "./fixtures.js";

interface FakeRoute {
  status?: number;
  body: string;
  contentType?: string;
}

function fakeFetch(routes: Map<string, FakeRoute>): typeof fetch {
  return async (input: string | URL | Request): Promise<Response> => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input.url;
    const route = routes.get(url);
    if (!route) throw new Error(`unmocked URL: ${url}`);
    return new Response(route.body, {
      status: route.status ?? 200,
      headers: { "content-type": route.contentType ?? "application/json" },
    });
  };
}

describe("createAttestedFetch", () => {
  it("verifies on first call and caches", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain);
    const report = buildSnpReport(chain, { tagHex: manifest.tagHex });
    const env = envelopeDict(chain, report, {
      tagHex: manifest.tagHex,
      manifestJws: manifest.jws,
    });
    env["trust_bundle_url"] = TRUST_BUNDLE_URL;

    const routes = new Map<string, FakeRoute>([
      ["https://api.example.test/attestation", { body: JSON.stringify(env) }],
      [TRUST_BUNDLE_URL, { body: bundle.jws, contentType: "application/jose" }],
      [
        "https://api.example.test/v1/ping",
        { body: JSON.stringify({ ok: true }) },
      ],
    ]);

    const f = createAttestedFetch({
      releaseRootPubKey: releaseRootPub,
      fetchImpl: fakeFetch(routes),
      spkiExtractor: async () => Buffer.from(SPKI_HEX, "hex"),
    });

    const r1 = await f("https://api.example.test/v1/ping");
    expect(r1.status).toBe(200);
    expect(f.cache.size()).toBe(1);

    // Second call hits cache (no second /attestation fetch needed).
    routes.delete("https://api.example.test/attestation");
    routes.delete(TRUST_BUNDLE_URL);
    const r2 = await f("https://api.example.test/v1/ping");
    expect(r2.status).toBe(200);
  });

  it("refuses non-HTTPS", async () => {
    const f = createAttestedFetch({
      releaseRootPubKey: (await import("node:crypto")).generateKeyPairSync(
        "ed25519",
      ).publicKey,
      spkiExtractor: async () => new Uint8Array(32),
      fetchImpl: fakeFetch(new Map()),
    });
    await expect(f("http://api.example.test/x")).rejects.toThrow(/non-HTTPS/);
  });

  it("propagates SPKIMismatchError when peer cert disagrees with envelope", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain);
    const report = buildSnpReport(chain, { tagHex: manifest.tagHex });
    const env = envelopeDict(chain, report, {
      tagHex: manifest.tagHex,
      manifestJws: manifest.jws,
    });

    const routes = new Map<string, FakeRoute>([
      ["https://api.example.test/attestation", { body: JSON.stringify(env) }],
      [TRUST_BUNDLE_URL, { body: bundle.jws }],
    ]);

    const f = createAttestedFetch({
      releaseRootPubKey: releaseRootPub,
      fetchImpl: fakeFetch(routes),
      spkiExtractor: async () => Buffer.alloc(32, 0xff), // wrong SPKI
    });

    await expect(f("https://api.example.test/v1/ping")).rejects.toThrow(
      /live TLS SubjectPublicKeyInfo/,
    );
  });

  it("supports {jws: ...} JSON-wrapped bundle bodies", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain);
    const report = buildSnpReport(chain, { tagHex: manifest.tagHex });
    const env = envelopeDict(chain, report, {
      tagHex: manifest.tagHex,
      manifestJws: manifest.jws,
    });

    const routes = new Map<string, FakeRoute>([
      ["https://api.example.test/attestation", { body: JSON.stringify(env) }],
      [TRUST_BUNDLE_URL, { body: JSON.stringify({ jws: bundle.jws }) }],
      ["https://api.example.test/v1/x", { body: "{}" }],
    ]);

    const f = createAttestedFetch({
      releaseRootPubKey: releaseRootPub,
      fetchImpl: fakeFetch(routes),
      spkiExtractor: async () => Buffer.from(SPKI_HEX, "hex"),
    });

    const r = await f("https://api.example.test/v1/x");
    expect(r.status).toBe(200);
  });
});
