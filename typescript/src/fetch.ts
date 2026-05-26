/**
 * `createAttestedFetch`: a drop-in `fetch`-compatible function that pins
 * every HTTPS request to an SEV-SNP attested binary by running the §9.2
 * verifier before returning the first response.
 *
 * Mirrors `attest (Python)/transport.py`. Node-only
 * in v0.1: peer cert extraction uses `node:tls`. Browser support is
 * deferred — fetch in the browser does not expose peer certs.
 */

import { createHash, X509Certificate, type KeyObject } from "node:crypto";
import { connect as tlsConnect, type PeerCertificate } from "node:tls";

import { verifyAzVTPM } from "./azVtpm.js";
import {
  ENVELOPE_SCHEMA_V1,
  ENVELOPE_SCHEMA_V1_AZ_VTPM,
  parseEnvelope,
  parseEnvelopeAzVTPM,
  type Envelope,
  type EnvelopeAzVTPM,
} from "./envelope.js";
import {
  BundleMalformedError,
  EnvelopeMalformedError,
  SchemaMismatchError,
} from "./errors.js";
import { loadBundledReleaseRoot } from "./releaseRoot.js";
import { verify, type VerifiedTuple, type VerifyOptions } from "./verify.js";

type AttestationEnvelope = Envelope | EnvelopeAzVTPM;

export interface AttestedFetchOptions {
  /** Override the bundled release-root pubkey (e.g. for tests). */
  releaseRootPubKey?: KeyObject;
  /**
   * Underlying fetch impl. Defaults to global `fetch` (Node 20+).
   * Useful for injection in tests.
   */
  fetchImpl?: typeof fetch;
  /**
   * Override for live TLS SPKI extraction (test injection seam).
   * Receives `{host, port}` and returns the 32-byte SHA-256 of the
   * leaf cert's SubjectPublicKeyInfo.
   */
  spkiExtractor?: (host: string, port: number) => Promise<Uint8Array>;
  /** Forward-only verifier options (e.g. `now`). */
  verifyOptions?: VerifyOptions;
}

/** Cache key: `(host, port, spki_hex)`. */
interface CacheEntry {
  readonly verified: VerifiedTuple;
}

class VerificationCache {
  private readonly entries = new Map<string, CacheEntry>();

  private key(host: string, port: number, spki: Uint8Array): string {
    return `${host}:${port}:${Buffer.from(spki).toString("hex")}`;
  }

  get(host: string, port: number, spki: Uint8Array): VerifiedTuple | undefined {
    const k = this.key(host, port, spki);
    const entry = this.entries.get(k);
    if (!entry) return undefined;
    if (entry.verified.bundleValidUntil.getTime() < Date.now()) {
      this.entries.delete(k);
      return undefined;
    }
    return entry.verified;
  }

  put(
    host: string,
    port: number,
    spki: Uint8Array,
    verified: VerifiedTuple,
  ): void {
    this.entries.set(this.key(host, port, spki), { verified });
  }

  size(): number {
    return this.entries.size;
  }
}

export interface AttestedFetch {
  (input: string | URL | Request, init?: RequestInit): Promise<Response>;
  /** Inspect or clear the verification cache (mainly for tests). */
  readonly cache: VerificationCache;
}

export function createAttestedFetch(
  opts: AttestedFetchOptions = {},
): AttestedFetch {
  const releaseRoot = opts.releaseRootPubKey ?? loadBundledReleaseRoot();
  const fetchImpl = opts.fetchImpl ?? fetch;
  const extractSpki = opts.spkiExtractor ?? defaultSpkiExtractor;
  const cache = new VerificationCache();

  const attestedFetch: AttestedFetch = Object.assign(
    async (
      input: string | URL | Request,
      init?: RequestInit,
    ): Promise<Response> => {
      const url = inputToUrl(input);
      if (url.protocol !== "https:") {
        throw new Error(
          `createAttestedFetch refuses non-HTTPS request: ${url.protocol}//${url.host}`,
        );
      }
      const port = url.port === "" ? 443 : Number(url.port);

      const spki = await extractSpki(url.hostname, port);
      let cached = cache.get(url.hostname, port, spki);
      if (!cached) {
        const envelope = await fetchEnvelope(url, fetchImpl);
        const bundleJws = await fetchBundle(envelope.trustBundleUrl, fetchImpl);
        cached = verifyFetchedEnvelope(
          envelope,
          bundleJws,
          releaseRoot,
          spki,
          opts.verifyOptions ?? {},
        );
        cache.put(url.hostname, port, spki, cached);
      }

      return fetchImpl(input, init);
    },
    { cache },
  );
  return attestedFetch;
}

function inputToUrl(input: string | URL | Request): URL {
  if (typeof input === "string") return new URL(input);
  if (input instanceof URL) return input;
  return new URL(input.url);
}

async function fetchEnvelope(
  reqUrl: URL,
  fetchImpl: typeof fetch,
): Promise<AttestationEnvelope> {
  const url = new URL("/attestation", `${reqUrl.protocol}//${reqUrl.host}`);
  const resp = await fetchImpl(url, { method: "GET" });
  if (!resp.ok) {
    throw new EnvelopeMalformedError(
      `GET ${url.href} returned HTTP ${resp.status}`,
    );
  }
  let body: unknown;
  try {
    body = await resp.json();
  } catch (e) {
    throw new EnvelopeMalformedError(
      `GET ${url.href} body is not JSON: ${(e as Error).message}`,
    );
  }
  return parseFetchedEnvelope(body);
}

function parseFetchedEnvelope(body: unknown): AttestationEnvelope {
  const schema =
    typeof body === "object" && body !== null && !Array.isArray(body)
      ? (body as { schema?: unknown }).schema
      : undefined;

  if (schema === ENVELOPE_SCHEMA_V1) {
    return parseEnvelope(body);
  }

  if (schema === ENVELOPE_SCHEMA_V1_AZ_VTPM) {
    return parseEnvelopeAzVTPM(body);
  }

  throw new SchemaMismatchError(
    `unknown envelope schema ${JSON.stringify(schema)} ` +
      `(supported: ${ENVELOPE_SCHEMA_V1}, ${ENVELOPE_SCHEMA_V1_AZ_VTPM})`,
  );
}

function verifyFetchedEnvelope(
  envelope: AttestationEnvelope,
  bundleJws: string,
  releaseRootPubKey: KeyObject,
  liveTlsSpki: Uint8Array,
  verifyOptions: VerifyOptions,
): VerifiedTuple {
  if (envelope.schema === ENVELOPE_SCHEMA_V1) {
    return verify(
      envelope as Envelope,
      bundleJws,
      releaseRootPubKey,
      liveTlsSpki,
      verifyOptions,
    );
  }

  if (envelope.schema === ENVELOPE_SCHEMA_V1_AZ_VTPM) {
    return verifyAzVTPM(
      envelope as EnvelopeAzVTPM,
      bundleJws,
      releaseRootPubKey,
      liveTlsSpki,
      verifyOptions,
    );
  }

  throw new SchemaMismatchError(
    `unknown envelope schema ${JSON.stringify(envelope.schema)} ` +
      `(supported: ${ENVELOPE_SCHEMA_V1}, ${ENVELOPE_SCHEMA_V1_AZ_VTPM})`,
  );
}

async function fetchBundle(
  bundleUrl: string,
  fetchImpl: typeof fetch,
): Promise<string> {
  const resp = await fetchImpl(bundleUrl, { method: "GET" });
  if (!resp.ok) {
    throw new BundleMalformedError(
      `GET ${bundleUrl} returned HTTP ${resp.status}`,
    );
  }
  const text = (await resp.text()).trim();
  if (text.length === 0) {
    throw new BundleMalformedError(`GET ${bundleUrl} returned empty body`);
  }
  // Allow either raw JWS or {"jws": "..."}.
  if (text.startsWith("{")) {
    try {
      const obj = JSON.parse(text) as Record<string, unknown>;
      if (typeof obj["jws"] === "string") return obj["jws"];
      throw new BundleMalformedError(`bundle JSON has no "jws" field`);
    } catch (e) {
      if (e instanceof BundleMalformedError) throw e;
      throw new BundleMalformedError(
        `bundle JSON parse: ${(e as Error).message}`,
      );
    }
  }
  return text;
}

/**
 * Default SPKI extractor: open a separate TLS connection to the host,
 * read the leaf certificate, return SHA-256 of its SubjectPublicKeyInfo.
 *
 * This is a fragile pattern but it is the only way to get the peer cert
 * from a Node `fetch` without rolling a custom undici Agent. The cost is
 * one extra TLS handshake per `(host, port)` pair on the first request.
 */
function defaultSpkiExtractor(host: string, port: number): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect(
      { host, port, servername: host, rejectUnauthorized: false },
      () => {
        try {
          const peerCert = socket.getPeerCertificate(
            true,
          ) as PeerCertificate & {
            raw?: Buffer;
          };
          socket.end();
          if (!peerCert?.raw) {
            reject(new Error(`no peer cert from ${host}:${port}`));
            return;
          }
          const spkiBytes = extractSpkiFromDer(peerCert.raw);
          resolve(createHash("sha256").update(spkiBytes).digest());
        } catch (e) {
          reject(e as Error);
        }
      },
    );
    socket.on("error", reject);
  });
}

/**
 * Extract the SubjectPublicKeyInfo bytes from a DER-encoded X.509
 * certificate. We avoid pulling in a full ASN.1 library by using
 * `X509Certificate.publicKey.export({format: "der", type: "spki"})`.
 */
function extractSpkiFromDer(der: Buffer): Buffer {
  const cert = new X509Certificate(der);
  return cert.publicKey.export({ format: "der", type: "spki" }) as Buffer;
}
