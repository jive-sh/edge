import { describe, expect, test } from "bun:test";
import { Option, Result, Schema } from "effect";
import { bytesToBase64, bytesToHex } from "../src/lib/common";
import {
  DEFAULT_MAX_BODY_BYTES,
  HARD_MAX_BODY_BYTES,
  type WebhookIngressDescriptor,
  WebhookIngressDescriptorSchema,
  checkBodySize,
  evaluateHandshake,
  extractJsonDotPath,
  extractKeyValue,
  isIpInCidrs,
  resolveMaxBodyBytes,
  verifyEd25519Signature,
  verifyMtlsClientCert,
} from "../src/lib/ingress-rules";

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
    return {
      publicKeyHex: bytesToHex(rawPublic),
      privateKey: generated.privateKey,
    };
  }

  test("verifies valid hex and base64 signatures and rejects tampered payloads", async () => {
    const { publicKeyHex, privateKey } = await generateEd25519Keypair();
    const rawBody = new TextEncoder().encode('{"type":1,"id":"evt_123"}');
    const timestamp = "1700000000";
    const signedPayload = new TextEncoder().encode(`${timestamp}{"type":1,"id":"evt_123"}`);
    const sigBytes = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, signedPayload));

    const hexHeaders = new Headers({
      "x-signature-ed25519": bytesToHex(sigBytes),
      "x-signature-timestamp": timestamp,
    });

    const validHex = await verifyEd25519Signature({
      config: {
        type: "ed25519-public-key",
        publicKeyHex,
        signatureHeader: "x-signature-ed25519",
        signatureFormat: Option.some("hex"),
        timestampHeader: Option.some("x-signature-timestamp"),
        maxSkewSeconds: Option.some(300),
      },
      headers: hexHeaders,
      rawBody,
      nowMs: 1_700_000_050_000,
    });
    expect(validHex).toBe(true);

    // Reject expired timestamp outside skew window
    const staleTimestamp = await verifyEd25519Signature({
      config: {
        type: "ed25519-public-key",
        publicKeyHex,
        signatureHeader: "x-signature-ed25519",
        signatureFormat: Option.some("hex"),
        timestampHeader: Option.some("x-signature-timestamp"),
        maxSkewSeconds: Option.some(60),
      },
      headers: hexHeaders,
      rawBody,
      nowMs: 1_700_000_500_000,
    });
    expect(staleTimestamp).toBe(false);

    // Reject tampered body
    const tamperedBody = new TextEncoder().encode('{"type":2,"id":"evt_123"}');
    const tamperedValid = await verifyEd25519Signature({
      config: {
        type: "ed25519-public-key",
        publicKeyHex,
        signatureHeader: "x-signature-ed25519",
        signatureFormat: Option.some("hex"),
        timestampHeader: Option.some("x-signature-timestamp"),
        maxSkewSeconds: Option.some(300),
      },
      headers: hexHeaders,
      rawBody: tamperedBody,
      nowMs: 1_700_000_050_000,
    });
    expect(tamperedValid).toBe(false);

    // Base64 signature without timestamp header
    const rawBodySig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, rawBody));
    const base64Headers = new Headers({ "x-sig": bytesToBase64(rawBodySig) });
    const validBase64 = await verifyEd25519Signature({
      config: {
        type: "ed25519-public-key",
        publicKeyHex,
        signatureHeader: "x-sig",
        signatureFormat: Option.some("base64"),
        timestampHeader: Option.none(),
        maxSkewSeconds: Option.none(),
      },
      headers: base64Headers,
      rawBody,
      nowMs: 1_700_000_050_000,
    });
    expect(validBase64).toBe(true);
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

describe("Handshake evaluation, dot-path extraction, and body-size cap", () => {
  const baseDescriptor: WebhookIngressDescriptor = {
    edgeVerify: { type: "ip-allowlist-static", cidrs: ["192.0.2.0/24"] },
    handshake: Option.none(),
    routingKey: { source: "json", path: "installation.id" },
    deliveryId: { source: "header", name: "x-github-delivery" },
    maxBodyBytes: Option.none(),
  };

  test("evaluates header-equals-ok handshake", async () => {
    const descriptor: WebhookIngressDescriptor = {
      ...baseDescriptor,
      handshake: Option.some({
        type: "header-equals-ok",
        header: "x-github-event",
        equals: "ping",
        responseBody: Option.some("pong"),
        status: Option.some(200),
      }),
    };
    const maybeMatched = evaluateHandshake(descriptor, new Headers({ "x-github-event": "ping" }), Option.none());
    expect(Option.isSome(maybeMatched)).toBe(true);
    if (Option.isSome(maybeMatched)) {
      expect(maybeMatched.value.status).toBe(200);
      expect(await maybeMatched.value.text()).toBe("pong");
    }

    const maybeIgnored = evaluateHandshake(descriptor, new Headers({ "x-github-event": "push" }), Option.none());
    expect(Option.isNone(maybeIgnored)).toBe(true);
  });

  test("evaluates json-field-echo handshake (JSON field and plain text modes)", async () => {
    const jsonModeDescriptor: WebhookIngressDescriptor = {
      ...baseDescriptor,
      handshake: Option.some({
        type: "json-field-echo",
        matchField: "type",
        matchEquals: "url_verification",
        echoField: "challenge",
        responseField: Option.some("challenge"),
      }),
    };
    const maybeJsonResp = evaluateHandshake(jsonModeDescriptor, new Headers(), Option.some({ type: "url_verification", challenge: "chal_abc123" }));
    expect(Option.isSome(maybeJsonResp)).toBe(true);
    if (Option.isSome(maybeJsonResp)) {
      expect(maybeJsonResp.value.status).toBe(200);
      expect(await maybeJsonResp.value.json()).toEqual({ challenge: "chal_abc123" });
    }

    const plainModeDescriptor: WebhookIngressDescriptor = {
      ...baseDescriptor,
      handshake: Option.some({
        type: "json-field-echo",
        matchField: "type",
        matchEquals: "url_verification",
        echoField: "challenge",
        responseField: Option.none(),
      }),
    };
    const maybePlainResp = evaluateHandshake(plainModeDescriptor, new Headers(), Option.some({ type: "url_verification", challenge: "chal_plain" }));
    expect(Option.isSome(maybePlainResp)).toBe(true);
    if (Option.isSome(maybePlainResp)) {
      expect(await maybePlainResp.value.text()).toBe("chal_plain");
    }
  });

  test("evaluates json-literal handshake", async () => {
    const descriptor: WebhookIngressDescriptor = {
      ...baseDescriptor,
      handshake: Option.some({
        type: "json-literal",
        matchField: "type",
        matchEquals: 1,
        responseJson: { type: 1 },
        status: Option.some(200),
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

  test("extracts nested JSON dot paths safely and blocks prototype pollution segments", () => {
    const payload = {
      installation: { id: 42019 },
      events: [{ delivery: { uuid: "del-99" } }],
    };
    expect(extractJsonDotPath(payload, "installation.id")).toEqual(Option.some(42019));
    expect(extractJsonDotPath(payload, "events.0.delivery.uuid")).toEqual(Option.some("del-99"));
    expect(extractJsonDotPath(payload, "installation.missing")).toEqual(Option.none());
    expect(extractJsonDotPath(payload, "__proto__.polluted")).toEqual(Option.none());
    expect(extractJsonDotPath(payload, "constructor.prototype")).toEqual(Option.none());

    expect(extractKeyValue({ source: "json", path: "installation.id" }, new Headers(), Option.some(payload))).toEqual(Option.some("42019"));
    expect(extractKeyValue({ source: "header", name: "x-delivery" }, new Headers({ "x-delivery": " d-1 " }), Option.none())).toEqual(Option.some("d-1"));
  });

  test("enforces body-size caps and schema validation", () => {
    expect(resolveMaxBodyBytes(baseDescriptor)).toBe(DEFAULT_MAX_BODY_BYTES);
    expect(checkBodySize(new Uint8Array(1024), 1024)).toBe(true);
    expect(checkBodySize(new Uint8Array(1025), 1024)).toBe(false);
    expect(checkBodySize(new Uint8Array(HARD_MAX_BODY_BYTES + 1), HARD_MAX_BODY_BYTES + 100)).toBe(false);

    const invalid = Schema.decodeUnknownResult(WebhookIngressDescriptorSchema)({
      edgeVerify: {
        type: "ip-allowlist-feed",
        feedUrl: "http://insecure.example/meta",
        jsonPath: "hooks",
        refreshIntervalSeconds: 3600,
      },
      routingKey: { source: "json", path: "installation.id" },
      deliveryId: { source: "header", name: "x-github-delivery" },
    });
    expect(Result.isFailure(invalid)).toBe(true);
  });
});
