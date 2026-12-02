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

// ── End to end against a local TLS server ────────────────────────────

import { execFileSync } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach } from "vitest";

import { AttestationError, loadReleaseRoot } from "../src/index.js";

interface LocalServer {
  url: string;
  ca: string;
  spkiHex: string;
  /** Method and path of every request received, in order. */
  received: string[];
  bodies: string[];
  documents: Map<string, string>;
  /** Path → `Location` of a 307 response. */
  redirects: Map<string, string>;
  close(): Promise<void>;
}

async function startServer(): Promise<LocalServer> {
  const dir = mkdtempSync(join(tmpdir(), "attest-tls-"));
  try {
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
      "-nodes", "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem"),
      "-days", "1", "-subj", "/CN=localhost",
      "-addext", "subjectAltName=DNS:localhost",
    ], { stdio: "ignore" });
    const cert = readFileSync(join(dir, "cert.pem"), "utf8");
    const key = readFileSync(join(dir, "key.pem"), "utf8");
    const received: string[] = [];
    const bodies: string[] = [];
    const documents = new Map<string, string>();
    const redirects = new Map<string, string>();
    const server: Server = createServer({ cert, key }, (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        received.push(`${req.method} ${req.url}`);
        bodies.push(Buffer.concat(chunks).toString("utf8"));
        const location = redirects.get(req.url ?? "");
        if (location !== undefined) {
          res.writeHead(307, { location, connection: "close" });
          res.end();
          return;
        }
        const doc = documents.get(req.url ?? "");
        const known = doc !== undefined || (req.url ?? "").startsWith("/v1/");
        res.writeHead(known ? 200 : 404, { connection: "close" });
        res.end(doc ?? "ok");
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const spki = new X509Certificate(cert).publicKey.export({ format: "der", type: "spki" });
    return {
      url: `https://localhost:${(server.address() as AddressInfo).port}`,
      ca: cert,
      spkiHex: createHash("sha256").update(spki).digest("hex"),
      received,
      bodies,
      documents,
      redirects,
      close: () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Make `server` serve a valid envelope and bundle for its own TLS key. */
async function attestServer(server: LocalServer) {
  const chain = await buildChain();
  const release = setupRelease(chain);
  const report = buildSnpReport(chain, {
    spkiHex: server.spkiHex,
    tagHex: release.manifest.tagHex,
  });
  const env = envelopeDict(chain, report, {
    tagHex: release.manifest.tagHex,
    manifestJws: release.manifest.jws,
  });
  env["tls_spki_sha256"] = server.spkiHex;
  env["trust_bundle_url"] = `${server.url}/bundle`;
  server.documents.set("/attestation", JSON.stringify(env));
  server.documents.set("/bundle", release.bundle.jws);
  return release;
}

const SECRET = "confidential manuscript";
const post = { method: "POST", body: SECRET } as const;

describe("createAttestedFetch over real TLS", () => {
  let server: LocalServer;
  beforeEach(async () => { server = await startServer(); });
  afterEach(async () => { await server.close(); });

  it("sends nothing to a host that fails attestation", async () => {
    const f = createAttestedFetch({ ca: server.ca });
    await expect(f(`${server.url}/v1/chat/completions`, post)).rejects.toBeInstanceOf(AttestationError);
    expect(server.received).toEqual(["GET /attestation"]);
    await f.close();
  });

  it("sends the request once the host is verified", async () => {
    const release = await attestServer(server);
    const f = createAttestedFetch({ ca: server.ca, releaseRootPubKey: release.releaseRootPub });
    const resp = await f(`${server.url}/v1/chat/completions`, post);
    expect(resp).toBeInstanceOf(Response);
    expect(resp.status).toBe(200);
    expect(await resp.text()).toBe("ok");
    expect((await f(new Request(`${server.url}/v1/models`))).status).toBe(200);
    // Verified first, then sent; the second request reuses the verification.
    expect(server.received).toEqual([
      "GET /attestation", "GET /bundle", "POST /v1/chat/completions", "GET /v1/models",
    ]);
    expect(server.bodies[2]).toBe(SECRET);
    await f.close();
  });

  it("does not follow a redirect", async () => {
    const release = await attestServer(server);
    server.redirects.set("/v1/moved", "http://example.invalid/elsewhere");
    const f = createAttestedFetch({ ca: server.ca, releaseRootPubKey: release.releaseRootPub });
    const resp = await f(`${server.url}/v1/moved`, post);
    expect(resp.status).toBe(307);
    await expect(f(`${server.url}/v1/moved`, { ...post, redirect: "error" })).rejects.toThrow(/redirect/);
    await f.close();
  });

  it("re-verifies and keeps working after its pins are dropped", async () => {
    const release = await attestServer(server);
    const f = createAttestedFetch({ ca: server.ca, releaseRootPubKey: release.releaseRootPub });
    expect((await f(`${server.url}/v1/models`)).status).toBe(200);
    f.cache.dropHost("localhost", Number(new URL(server.url).port)); // as when the bundle expires
    expect((await f(`${server.url}/v1/models`)).status).toBe(200);
    expect(server.received.filter((r) => r === "GET /attestation")).toHaveLength(2);
    await f.close();
  });

  it("refuses, in the handshake, a host whose key is not the verified one", async () => {
    const release = await attestServer(server);
    // The verifier is told the host's key is some other key, and the
    // evidence vouches for that other key: verification passes, but the
    // key the host really presents was never verified.
    const other = "5a".repeat(32);
    const chain = await buildChain();
    const rel = setupRelease(chain);
    const report = buildSnpReport(chain, { spkiHex: other, tagHex: rel.manifest.tagHex });
    const env = envelopeDict(chain, report, { tagHex: rel.manifest.tagHex, manifestJws: rel.manifest.jws });
    env["tls_spki_sha256"] = other;
    env["trust_bundle_url"] = `${server.url}/bundle`;
    server.documents.set("/attestation", JSON.stringify(env));
    server.documents.set("/bundle", rel.bundle.jws);
    void release;

    const f = createAttestedFetch({
      ca: server.ca,
      releaseRootPubKey: rel.releaseRootPub,
      spkiExtractor: async () => Buffer.from(other, "hex"),
    });
    await expect(f(`${server.url}/v1/chat/completions`, post)).rejects.toBeInstanceOf(AttestationError);
    expect(server.received.filter((r) => r.startsWith("POST"))).toEqual([]);
    await f.close();
  });
});

describe("loadReleaseRoot", () => {
  it("accepts every documented form of the key", () => {
    const key = loadReleaseRoot();
    const der = key.export({ format: "der", type: "spki" }) as Buffer;
    const raw = der.subarray(12);
    const pem = key.export({ format: "pem", type: "spki" }) as string;
    // What readFileSync("release-root.pub") returns for a hex file.
    const hexFile = Buffer.from(raw.toString("hex") + "\n");
    for (const form of [key, raw, new Uint8Array(raw), hexFile, hexFile.toString(), pem, Buffer.from(pem)]) {
      expect(loadReleaseRoot(form).export({ format: "der", type: "spki" })).toEqual(der);
    }
  });
});
