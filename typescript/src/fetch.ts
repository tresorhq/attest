/**
 * `createAttestedFetch`: a drop-in `fetch`-compatible function that pins
 * every HTTPS request to an SEV-SNP attested binary.
 *
 * Before the first request to a host is sent, the §9.2 verifier runs
 * against that host's attestation. The request then travels on a
 * connection whose TLS handshake is checked against the verified key: a
 * peer presenting any other key is refused during the handshake, before a
 * byte of the request is written.
 *
 * Mirrors `attest (Python)/transport.py`. Node-only: browsers do not
 * expose peer certificates to `fetch`.
 */

import { createHash, X509Certificate, type KeyObject } from "node:crypto";
import {
  checkServerIdentity,
  connect as tlsConnect,
  type PeerCertificate,
} from "node:tls";

import { Agent, fetch as undiciFetch } from "undici";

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
  SPKIMismatchError,
} from "./errors.js";
import { loadReleaseRoot, type ReleaseRootInput } from "./releaseRoot.js";
import { verify, type VerifiedTuple, type VerifyOptions } from "./verify.js";

type AttestationEnvelope = Envelope | EnvelopeAzVTPM;

export interface AttestedFetchOptions {
  /**
   * Override the bundled release-root pubkey. Accepts a `KeyObject`, the
   * raw 32 bytes, or the contents of a key file (hex or PEM).
   */
  releaseRootPubKey?: ReleaseRootInput;
  /**
   * Extra CA certificate(s) to trust, PEM. Use for a private deployment
   * whose TLS certificate is not issued by a public CA.
   */
  ca?: string | Buffer | Array<string | Buffer>;
  /**
   * Replaces the built-in transport for every request, including the
   * caller's. Test seam: a custom implementation cannot be pinned to the
   * verified TLS key, so supplying it gives up that guarantee.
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

  private live(): string[] {
    const now = Date.now();
    return [...this.entries]
      .filter(([, e]) => e.verified.bundleValidUntil.getTime() >= now)
      .map(([k]) => k);
  }

  /** Whether an unexpired verification exists for `host:port`. */
  hasHost(host: string, port: number): boolean {
    return this.live().some((k) => k.startsWith(`${host}:${port}:`));
  }

  /** Whether `host:port` was verified before, even if that has expired. */
  knowsHost(host: string, port: number): boolean {
    return [...this.entries.keys()].some((k) =>
      k.startsWith(`${host}:${port}:`),
    );
  }

  /**
   * Whether `spki` is a verified, unexpired TLS key for `host`. The port is
   * not part of the check: a peer that completes a handshake with this key
   * holds the very key that was attested for the host.
   */
  isPinned(host: string, spki: Uint8Array): boolean {
    const hex = Buffer.from(spki).toString("hex");
    return this.live().some(
      (k) => k.startsWith(`${host}:`) && k.endsWith(`:${hex}`),
    );
  }

  dropHost(host: string, port: number): void {
    for (const k of [...this.entries.keys()]) {
      if (k.startsWith(`${host}:${port}:`)) this.entries.delete(k);
    }
  }
}

export interface AttestedFetch {
  (input: string | URL | Request, init?: RequestInit): Promise<Response>;
  /** Inspect or clear the verification cache (mainly for tests). */
  readonly cache: VerificationCache;
  /** Close the idle connections this function keeps open. */
  close(): Promise<void>;
}

const NULL_BODY_STATUS = new Set([101, 204, 205, 304]);
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

/**
 * A `fetch` that sends through `agent`. The request is normalised with the
 * global `Request` and the result returned as a global `Response`, so
 * callers never see undici's own classes. Request bodies are buffered.
 */
function fetchThrough(currentAgent: () => Agent): typeof fetch {
  return async (input, init) => {
    const req = new Request(input, init);
    const body = req.body === null ? undefined : await req.arrayBuffer();
    const headers: [string, string][] = [];
    req.headers.forEach((value, name) => headers.push([name, value]));
    // Redirects are never followed: the next hop could be another host, or
    // plain HTTP, and would carry the request without having been verified.
    const resp = await undiciFetch(req.url, {
      method: req.method,
      headers,
      body: body === undefined ? null : new Uint8Array(body),
      redirect: "manual",
      integrity: req.integrity,
      signal: req.signal,
      // Read now, not before the body was buffered: a re-verification may
      // have replaced the pool in the meantime.
      dispatcher: currentAgent(),
    });
    if (req.redirect === "error" && REDIRECT_STATUS.has(resp.status)) {
      await resp.body?.cancel();
      throw new TypeError(`unexpected redirect from ${req.url}`);
    }
    const out = new Response(
      NULL_BODY_STATUS.has(resp.status)
        ? null
        : (resp.body as ReadableStream<Uint8Array> | null),
      {
        status: resp.status,
        statusText: resp.statusText,
        headers: [...resp.headers],
      },
    );
    Object.defineProperty(out, "url", { value: resp.url });
    return out;
  };
}

function isPinRejection(e: unknown): boolean {
  for (let cur = e, depth = 0; cur instanceof Error && depth < 8; depth++) {
    if (cur instanceof SPKIMismatchError) return true;
    cur = cur.cause;
  }
  return false;
}

export function createAttestedFetch(
  opts: AttestedFetchOptions = {},
): AttestedFetch {
  const releaseRoot = loadReleaseRoot(opts.releaseRootPubKey);
  const extractSpki = opts.spkiExtractor ?? defaultSpkiExtractor;
  const cache = new VerificationCache();

  // Two connection pools: `probe` fetches the public attestation documents
  // and never carries caller data; `pinned` carries the caller's requests
  // and refuses, in the TLS handshake, any peer whose key is not verified.
  let probe: Agent | undefined;
  let pinned: Agent | undefined;
  let probeFetch: typeof fetch;
  let pinnedFetch: typeof fetch;
  const newPinnedAgent = (): Agent =>
    new Agent({
      connect: {
        ca: opts.ca,
        // A resumed TLS session skips the identity check below.
        maxCachedSessions: 0,
        checkServerIdentity: (host, cert) => {
          const nameError = checkServerIdentity(host, cert);
          if (nameError) return nameError;
          const spki = createHash("sha256")
            .update(extractSpkiFromDer(cert.raw))
            .digest();
          return cache.isPinned(host, spki)
            ? undefined
            : new SPKIMismatchError(
                `${host} presented a TLS key other than the attested one`,
              );
        },
      },
    });
  if (opts.fetchImpl) {
    probeFetch = pinnedFetch = opts.fetchImpl;
  } else {
    const probeAgent = (probe = new Agent({ connect: { ca: opts.ca } }));
    pinned = newPinnedAgent();
    probeFetch = fetchThrough(() => probeAgent);
    pinnedFetch = fetchThrough(() => pinned as Agent);
  }

  // Set when a host's pins were dropped after a refused handshake.
  let repinPending = false;

  async function attest(url: URL, port: number): Promise<void> {
    // This host's pins are about to be replaced. Request connections to it
    // were opened under the old pins and would be reused without a new
    // handshake, so start a fresh pool and let the old one drain. A host
    // seen for the first time has no connections to retire.
    const repinning = repinPending || cache.knowsHost(url.hostname, port);
    repinPending = false;
    if (pinned && repinning) {
      void pinned.close().catch(() => undefined);
      pinned = newPinnedAgent();
    }
    const spki = await extractSpki(url.hostname, port);
    const envelope = await fetchEnvelope(url, probeFetch);
    const bundleJws = await fetchBundle(envelope.trustBundleUrl, probeFetch);
    const verified = verifyFetchedEnvelope(
      envelope,
      bundleJws,
      releaseRoot,
      spki,
      opts.verifyOptions ?? {},
    );
    cache.put(url.hostname, port, spki, verified);
  }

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

      if (!cache.hasHost(url.hostname, port)) await attest(url, port);
      // Kept so the request can be sent again after a re-verification.
      const request = new Request(input, init);
      try {
        return await pinnedFetch(request.clone());
      } catch (e) {
        if (!isPinRejection(e)) throw e;
      }

      // The handshake was refused before anything was sent: the host now
      // presents a key other than the verified one. Verify once more.
      cache.dropHost(url.hostname, port);
      repinPending = true;
      await attest(url, port);
      try {
        return await pinnedFetch(request);
      } catch (e) {
        if (isPinRejection(e)) {
          throw new SPKIMismatchError(
            `${url.host} presented a TLS key other than the attested one`,
          );
        }
        throw e;
      }
    },
    {
      cache,
      close: async () => {
        await Promise.all([probe?.close(), pinned?.close()]);
      },
    },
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
