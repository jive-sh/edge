import { describe, expect, test } from "bun:test";
import { Effect, Option, Result, Schema } from "effect";
import { bytesToBase64, bytesToHex } from "../src/lib/common";
import {
  HARD_MAX_BODY_BYTES,
  type WebhookIngressDescriptor,
  WebhookIngressDescriptorSchema,
  checkBodySize,
  edgeVerificationRulesOf,
  evaluateHandshake,
  extractJsonPath,
  extractKeyValue,
  isIpInCidrs,
  renderSignedTemplate,
  resolveMaxBodyBytes,
  verifyEd25519Signature,
  verifyEdgeIngress,
  verifyMtlsClientCert,
} from "../src/lib/ingress-rules";
import { createTestEdgeDb } from "./helpers/sqlite-edge-db";

describe("IPv4 and IPv6 CIDR matching", () => {
  test("matches IPv4 addresses within CIDRs and rejects addresses outside", () => {
    const cidrs = ["192.30.252.0/22", "140.82.112.0/20", "10.0.0.5/32"];
    expect(isIpInCidrs("192.30.252.1", cidrs)).toBe(true);
    expect(isIpInCidrs("192.30.255.254", cidrs)).toBe(true);
    expect(isIpInCidrs("192.30.251.255", cidrs)).toBe(false);
    expect(isIpInCidrs("192.31.0.1", cidrs)).toBe(false);
    expect(isIpInCidrs("140.82.127.42", cidrs)).toBe(true);
    expect(isIpInCidrs("10.0.0.5", cidrs)).toBe(true);
    expect(isIpInCidrs("10.0.0.6", cidrs)).toBe(false);
    expect(isIpInCidrs("203.0.113.9", ["0.0.0.0/0"])).toBe(true);
  });

  test("matches IPv6 addresses including compressed and IPv4-mapped forms", () => {
    const cidrs = ["2a0a:a440::/29", "2606:50c0::/32", "2001:db8:0:0::1/128"];
    expect(isIpInCidrs("2a0a:a440::1", cidrs)).toBe(true);
    expect(isIpInCidrs("2a0a:a447:ffff:ffff:ffff:ffff:ffff:ffff", cidrs)).toBe(true);
    expect(isIpInCidrs("2a0a:a448::1", cidrs)).toBe(false);
    expect(isIpInCidrs("2606:50c0:8000::154", cidrs)).toBe(true);
    expect(isIpInCidrs("2001:db8::1", cidrs)).toBe(true);
    expect(isIpInCidrs("2001:db8::2", cidrs)).toBe(false);

    // IPv4-mapped IPv6 client address matching IPv4 CIDR
    expect(isIpInCidrs("::ffff:192.30.252.44", ["192.30.252.0/22"])).toBe(true);
    expect(isIpInCidrs("::ffff:198.51.100.1", ["192.30.252.0/22"])).toBe(false);
  });

  test("safely rejects malformed IPs and malformed CIDRs", () => {
    expect(isIpInCidrs("not-an-ip", ["192.30.252.0/22"])).toBe(false);
    expect(isIpInCidrs("999.1.2.3", ["192.30.252.0/22"])).toBe(false);
    expect(isIpInCidrs("2001:db8::1::2", ["2001:db8::/32"])).toBe(false);
    expect(isIpInCidrs("192.30.252.1", ["bad-cidr/22", "192.30.252.0/99", ""])).toBe(false);
  });
});

describe("Ed25519 signature verification with real Web Crypto keypair", () => {
  function isCryptoKeyPair(value: CryptoKey | CryptoKeyPair): value is CryptoKeyPair {
    return "publicKey" in value && "privateKey" in value;
  }

  async function generateEd25519Keypair() {
    const generated = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    if (!isCryptoKeyPair(generated)) {
      throw new Error("Expected CryptoKeyPair from Ed25519 generateKey");
    }
    const rawPublic = new Uint8Array(await crypto.subtle.exportKey("raw", generated.publicKey));
    const spkiPublic = new Uint8Array(await crypto.subtle.exportKey("spki", generated.publicKey));
    return {
      publicKeyHex: bytesToHex(rawPublic),
      publicKeyBase64Raw: bytesToBase64(rawPublic),
      publicKeyBase64Spki: bytesToBase64(spkiPublic),
      privateKey: generated.privateKey,
    };
  }

  test("verifies hex, raw-base64, and SPKI-base64 public keys with signedTemplate and rejects stale/tampered payloads", async () => {
    const { publicKeyHex, publicKeyBase64Raw, publicKeyBase64Spki, privateKey } = await generateEd25519Keypair();
    const rawBody = new TextEncoder().encode('{"type":1,"id":"evt_123"}');
    const timestamp = "1700000000";
    const signedPayload = renderSignedTemplate("${timestamp}${body}", timestamp, rawBody);
    const sigBytes = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, signedPayload));

    const hexHeaders = new Headers({
      "x-signature-ed25519": bytesToHex(sigBytes),
      "x-signature-timestamp": timestamp,
    });

    const validHex = await verifyEd25519Signature({
      config: {
        kind: "ed25519-public-key",
        publicKey: publicKeyHex,
        signatureHeader: "x-signature-ed25519",
        timestampHeader: "x-signature-timestamp",
        encoding: "hex",
        signedTemplate: "${timestamp}${body}",
      },
      headers: hexHeaders,
      rawBody,
      nowMs: 1_700_000_050_000,
      maybeMaxSkewSeconds: Option.none(),
    });
    expect(validHex).toBe(true);

    // Reject expired timestamp outside skew window
    const staleTimestamp = await verifyEd25519Signature({
      config: {
        kind: "ed25519-public-key",
        publicKey: publicKeyHex,
        signatureHeader: "x-signature-ed25519",
        timestampHeader: "x-signature-timestamp",
        encoding: "hex",
        signedTemplate: "${timestamp}${body}",
      },
      headers: hexHeaders,
      rawBody,
      nowMs: 1_700_000_500_000,
      maybeMaxSkewSeconds: Option.some(60),
    });
    expect(staleTimestamp).toBe(false);

    // Reject tampered body
    const tamperedBody = new TextEncoder().encode('{"type":2,"id":"evt_123"}');
    const tamperedValid = await verifyEd25519Signature({
      config: {
        kind: "ed25519-public-key",
        publicKey: publicKeyHex,
        signatureHeader: "x-signature-ed25519",
        timestampHeader: "x-signature-timestamp",
        encoding: "hex",
        signedTemplate: "${timestamp}${body}",
      },
      headers: hexHeaders,
      rawBody: tamperedBody,
      nowMs: 1_700_000_050_000,
      maybeMaxSkewSeconds: Option.none(),
    });
    expect(tamperedValid).toBe(false);

    // Base64 signature + 32-byte raw base64 public key + custom dotted signedTemplate
    const dottedPayload = renderSignedTemplate("{timestamp}.{body}", timestamp, rawBody);
    const dottedSig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, dottedPayload));
    const base64Headers = new Headers({
      "x-sig": bytesToBase64(dottedSig),
      "x-ts": timestamp,
    });
    const validRawBase64 = await verifyEd25519Signature({
      config: {
        kind: "ed25519-public-key",
        publicKey: publicKeyBase64Raw,
        signatureHeader: "x-sig",
        timestampHeader: "x-ts",
        encoding: "base64",
        signedTemplate: "{timestamp}.{body}",
      },
      headers: base64Headers,
      rawBody,
      nowMs: 1_700_000_050_000,
      maybeMaxSkewSeconds: Option.none(),
    });
    expect(validRawBase64).toBe(true);

    // 44-byte SPKI base64 public key
    const validSpkiBase64 = await verifyEd25519Signature({
      config: {
        kind: "ed25519-public-key",
        publicKey: publicKeyBase64Spki,
        signatureHeader: "x-sig",
        timestampHeader: "x-ts",
        encoding: "base64",
        signedTemplate: "{timestamp}.{body}",
      },
      headers: base64Headers,
      rawBody,
      nowMs: 1_700_000_050_000,
      maybeMaxSkewSeconds: Option.none(),
    });
    expect(validSpkiBase64).toBe(true);
  });
});

describe("mTLS client cert SAN verification", () => {
  test("accepts verified certs with matching exact or wildcard SAN and rejects failures", () => {
    expect(
      verifyMtlsClientCert(
        Option.some({
          certVerified: "SUCCESS",
          certPresented: Option.some("1"),
          certSubjectDN: Option.some("CN=webhooks.acme.com,O=Acme"),
          certSubjectAlternativeNames: Option.some("DNS:hooks.acme.com,DNS:relay-1.eu.acme.com"),
        }),
        ["hooks.acme.com"],
      ),
    ).toBe(true);

    expect(
      verifyMtlsClientCert(
        Option.some({
          certVerified: "SUCCESS",
          certPresented: Option.some("1"),
          certSubjectDN: Option.none(),
          certSubjectAlternativeNames: Option.some(["DNS:edge-a.provider.example"]),
        }),
        ["*.provider.example"],
      ),
    ).toBe(true);

    // Reject unverified cert
    expect(
      verifyMtlsClientCert(
        Option.some({
          certVerified: "FAILED:expired",
          certPresented: Option.some("1"),
          certSubjectDN: Option.some("CN=hooks.acme.com"),
          certSubjectAlternativeNames: Option.some("DNS:hooks.acme.com"),
        }),
        ["hooks.acme.com"],
      ),
    ).toBe(false);

    // Reject wrong SAN
    expect(
      verifyMtlsClientCert(
        Option.some({
          certVerified: "SUCCESS",
          certPresented: Option.some("1"),
          certSubjectDN: Option.some("CN=evil.example"),
          certSubjectAlternativeNames: Option.some("DNS:evil.example"),
        }),
        ["hooks.acme.com"],
      ),
    ).toBe(false);

    // Reject missing tlsClientAuth
    expect(verifyMtlsClientCert(Option.none(), ["hooks.acme.com"])).toBe(false);
  });
});

describe("jive-abstract-connector@0.29.0 WebhookIngressDescriptor alignment", () => {
  const baseDescriptor: WebhookIngressDescriptor = {
    connector: "github",
    edgeVerify: { kind: "ip-allowlist-static", cidrs: ["192.0.2.0/24"] },
    handshake: Option.none(),
    routingKey: { from: "jsonPath", path: ["installation", "id"] },
    deliveryId: { from: "header", name: "x-github-delivery" },
    maxBodyBytes: 1_048_576,
  };

  test("decodes every jive-abstract-connector@0.29.0 variant and combined edgeVerify array", () => {
    const combinedRaw = {
      connector: "discord",
      edgeVerify: [
        {
          kind: "ip-allowlist-feed",
          url: "https://api.github.com/meta",
          jsonPath: ["hooks"],
          refreshIntervalSeconds: 3600,
        },
        {
          kind: "ip-allowlist-static",
          cidrs: ["192.0.2.0/24", "2001:db8::/32"],
        },
        {
          kind: "mtls-client-cert",
          allowedSans: ["platform-tls-client.slack.com"],
        },
        {
          kind: "ed25519-public-key",
          signatureHeader: "X-Signature-Ed25519",
          timestampHeader: "X-Signature-Timestamp",
          encoding: "hex",
          signedTemplate: "${timestamp}${body}",
          publicKey: "a".repeat(64),
        },
      ],
      handshake: {
        kind: "json-literal",
        matchPath: ["type"],
        matchValue: 1,
        responseBody: { type: 1 },
      },
      routingKey: { from: "jsonPath", path: ["guild_id"] },
      deliveryId: { from: "header", name: "x-discord-delivery" },
      maxBodyBytes: 10_485_760,
    };

    const decoded = Schema.decodeUnknownResult(WebhookIngressDescriptorSchema)(combinedRaw);
    expect(Result.isSuccess(decoded)).toBe(true);
    if (Result.isSuccess(decoded)) {
      expect(decoded.success.connector).toBe("discord");
      expect(edgeVerificationRulesOf(decoded.success).length).toBe(4);
      expect(resolveMaxBodyBytes(decoded.success)).toBe(HARD_MAX_BODY_BYTES);
    }
  });

  test("rejects legacy/mismatched descriptor field names and invalid values", () => {
    // Legacy `type` / `feedUrl` / string `jsonPath` / `source` must fail
    const legacyShape = Schema.decodeUnknownResult(WebhookIngressDescriptorSchema)({
      edgeVerify: {
        type: "ip-allowlist-feed",
        feedUrl: "https://api.github.com/meta",
        jsonPath: "hooks",
        refreshIntervalSeconds: 3600,
      },
      routingKey: { source: "json", path: "installation.id" },
      deliveryId: { source: "header", name: "x-github-delivery" },
    });
    expect(Result.isFailure(legacyShape)).toBe(true);

    // Non-HTTPS feed URL must fail
    const insecureFeed = Schema.decodeUnknownResult(WebhookIngressDescriptorSchema)({
      connector: "github",
      edgeVerify: {
        kind: "ip-allowlist-feed",
        url: "http://insecure.example/meta",
        jsonPath: ["hooks"],
        refreshIntervalSeconds: 3600,
      },
      routingKey: { from: "jsonPath", path: ["installation", "id"] },
      deliveryId: { from: "header", name: "x-github-delivery" },
      maxBodyBytes: 65_536,
    });
    expect(Result.isFailure(insecureFeed)).toBe(true);

    // Empty edgeVerify array and > 10 MiB maxBodyBytes must fail
    const emptyRules = Schema.decodeUnknownResult(WebhookIngressDescriptorSchema)({
      connector: "github",
      edgeVerify: [],
      routingKey: { from: "jsonPath", path: ["installation", "id"] },
      deliveryId: { from: "header", name: "x-github-delivery" },
      maxBodyBytes: 65_536,
    });
    expect(Result.isFailure(emptyRules)).toBe(true);

    const tooLargeCap = Schema.decodeUnknownResult(WebhookIngressDescriptorSchema)({
      connector: "github",
      edgeVerify: { kind: "ip-allowlist-static", cidrs: ["192.0.2.0/24"] },
      routingKey: { from: "jsonPath", path: ["installation", "id"] },
      deliveryId: { from: "header", name: "x-github-delivery" },
      maxBodyBytes: HARD_MAX_BODY_BYTES + 1,
    });
    expect(Result.isFailure(tooLargeCap)).toBe(true);
  });

  test("enforces logical AND across combined edgeVerify rules", async () => {
    const testDb = createTestEdgeDb();
    try {
      const descriptor: WebhookIngressDescriptor = {
        ...baseDescriptor,
        edgeVerify: [
          { kind: "ip-allowlist-static", cidrs: ["192.0.2.0/24"] },
          { kind: "mtls-client-cert", allowedSans: ["platform-tls-client.slack.com"] },
        ],
      };

      const bothPass = await Effect.runPromise(
        verifyEdgeIngress({
          db: testDb.db,
          descriptor,
          headers: new Headers(),
          rawBody: new Uint8Array(),
          maybeClientIp: Option.some("192.0.2.42"),
          maybeTlsClientAuth: Option.some({
            certVerified: "SUCCESS",
            certPresented: Option.some("1"),
            certSubjectDN: Option.none(),
            certSubjectAlternativeNames: Option.some("DNS:platform-tls-client.slack.com"),
          }),
          nowMs: 1_700_000_000_000,
        }),
      );
      expect(bothPass).toBe(true);

      const missingCert = await Effect.runPromise(
        verifyEdgeIngress({
          db: testDb.db,
          descriptor,
          headers: new Headers(),
          rawBody: new Uint8Array(),
          maybeClientIp: Option.some("192.0.2.42"),
          maybeTlsClientAuth: Option.none(),
          nowMs: 1_700_000_000_000,
        }),
      );
      expect(missingCert).toBe(false);
    } finally {
      testDb.close();
    }
  });

  test("evaluates header-equals-ok handshake", async () => {
    const descriptor: WebhookIngressDescriptor = {
      ...baseDescriptor,
      handshake: Option.some({
        kind: "header-equals-ok",
        header: "x-github-event",
        value: "ping",
      }),
    };
    const maybeMatched = evaluateHandshake(descriptor, new Headers({ "x-github-event": "ping" }), Option.none());
    expect(Option.isSome(maybeMatched)).toBe(true);
    if (Option.isSome(maybeMatched)) {
      expect(maybeMatched.value.status).toBe(200);
      expect(await maybeMatched.value.text()).toBe("ok");
    }

    const maybeIgnored = evaluateHandshake(descriptor, new Headers({ "x-github-event": "push" }), Option.none());
    expect(Option.isNone(maybeIgnored)).toBe(true);
  });

  test("evaluates json-field-echo handshake", async () => {
    const descriptor: WebhookIngressDescriptor = {
      ...baseDescriptor,
      handshake: Option.some({
        kind: "json-field-echo",
        matchPath: ["type"],
        matchValue: "url_verification",
        echoPath: ["challenge"],
      }),
    };
    const maybeResp = evaluateHandshake(descriptor, new Headers(), Option.some({ type: "url_verification", challenge: "chal_abc123" }));
    expect(Option.isSome(maybeResp)).toBe(true);
    if (Option.isSome(maybeResp)) {
      expect(maybeResp.value.status).toBe(200);
      expect(await maybeResp.value.text()).toBe("chal_abc123");
    }

    expect(Option.isNone(evaluateHandshake(descriptor, new Headers(), Option.some({ type: "event_callback" })))).toBe(true);
  });

  test("evaluates json-literal handshake", async () => {
    const descriptor: WebhookIngressDescriptor = {
      ...baseDescriptor,
      handshake: Option.some({
        kind: "json-literal",
        matchPath: ["type"],
        matchValue: 1,
        responseBody: { type: 1 },
      }),
    };
    const maybeResp = evaluateHandshake(descriptor, new Headers(), Option.some({ type: 1 }));
    expect(Option.isSome(maybeResp)).toBe(true);
    if (Option.isSome(maybeResp)) {
      expect(maybeResp.value.status).toBe(200);
      expect(await maybeResp.value.json()).toEqual({ type: 1 });
    }
    expect(Option.isNone(evaluateHandshake(descriptor, new Headers(), Option.some({ type: 2 })))).toBe(true);
  });

  test("extracts nested JSON path segments safely and blocks prototype pollution segments", () => {
    const payload = {
      installation: { id: 42019 },
      events: [{ delivery: { uuid: "del-99" } }],
    };
    expect(extractJsonPath(payload, ["installation", "id"])).toEqual(Option.some(42019));
    expect(extractJsonPath(payload, ["events", "0", "delivery", "uuid"])).toEqual(Option.some("del-99"));
    expect(extractJsonPath(payload, ["installation", "missing"])).toEqual(Option.none());
    expect(extractJsonPath(payload, ["__proto__", "polluted"])).toEqual(Option.none());
    expect(extractJsonPath(payload, ["constructor", "prototype"])).toEqual(Option.none());

    expect(extractKeyValue({ from: "jsonPath", path: ["installation", "id"] }, new Headers(), Option.some(payload))).toEqual(Option.some("42019"));
    expect(extractKeyValue({ from: "header", name: "x-delivery" }, new Headers({ "x-delivery": " d-1 " }), Option.none())).toEqual(Option.some("d-1"));
  });

  test("enforces body-size caps up to 10 MiB", () => {
    expect(resolveMaxBodyBytes(baseDescriptor)).toBe(1_048_576);
    expect(checkBodySize(new Uint8Array(1024), 1024)).toBe(true);
    expect(checkBodySize(new Uint8Array(1025), 1024)).toBe(false);
    expect(checkBodySize(new Uint8Array(HARD_MAX_BODY_BYTES), HARD_MAX_BODY_BYTES)).toBe(true);
    expect(checkBodySize(new Uint8Array(HARD_MAX_BODY_BYTES + 1), HARD_MAX_BODY_BYTES + 100)).toBe(false);
  });
});
