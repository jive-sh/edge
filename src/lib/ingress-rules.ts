import { Effect, Option, Predicate, Schema } from "effect";
import { base64ToBytes, hexToBytes, isSafeHttpsUrl, jsonResponse } from "./common";
import type { EdgeDb } from "./d1";

/** Default maximum webhook request body size (1 MiB) when not declared in a descriptor. */
export const DEFAULT_MAX_BODY_BYTES = 1_048_576;

/** Hard upper bound on accepted webhook request bodies (5 MiB) to protect Worker memory. */
export const HARD_MAX_BODY_BYTES = 5_242_880;

/** Default Ed25519 signature replay window in seconds (5 minutes) when `timestampHeader` is declared. */
export const DEFAULT_ED25519_MAX_SKEW_SECONDS = 300;

const SafeHttpsUrlSchema = Schema.NonEmptyString.check(
  Schema.makeFilter((url: string) => (isSafeHttpsUrl(url) ? true : `"${url}" must be a valid https:// URL without credentials`)),
);

const PositiveIntSchema = Schema.Int.check(Schema.isGreaterThan(0));

const BoundedBodyBytesSchema = Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: HARD_MAX_BODY_BYTES }));

const HttpStatusSchema = Schema.Int.check(Schema.isBetween({ minimum: 200, maximum: 299 }));

const Ed25519PublicKeyHexSchema = Schema.NonEmptyString.check(Schema.isPattern(/^[0-9a-fA-F]{64}$/)).annotate({
  description: "32-byte raw Ed25519 public key encoded as 64 hexadecimal characters.",
});

/** Secret-free edge verification strategy declared by a connector package. */
export const IpAllowlistFeedVerifySchema = Schema.Struct({
  type: Schema.Literal("ip-allowlist-feed"),
  feedUrl: SafeHttpsUrlSchema,
  jsonPath: Schema.NonEmptyString,
  refreshIntervalSeconds: PositiveIntSchema,
});
export type IpAllowlistFeedVerify = typeof IpAllowlistFeedVerifySchema.Type;

export const IpAllowlistStaticVerifySchema = Schema.Struct({
  type: Schema.Literal("ip-allowlist-static"),
  cidrs: Schema.NonEmptyArray(Schema.NonEmptyString),
});
export type IpAllowlistStaticVerify = typeof IpAllowlistStaticVerifySchema.Type;

export const MtlsClientCertVerifySchema = Schema.Struct({
  type: Schema.Literal("mtls-client-cert"),
  allowedSans: Schema.NonEmptyArray(Schema.NonEmptyString),
});
export type MtlsClientCertVerify = typeof MtlsClientCertVerifySchema.Type;

export const Ed25519PublicKeyVerifySchema = Schema.Struct({
  type: Schema.Literal("ed25519-public-key"),
  publicKeyHex: Ed25519PublicKeyHexSchema,
  signatureHeader: Schema.NonEmptyString,
  signatureFormat: Schema.OptionFromOptionalKey(Schema.Literals(["hex", "base64"])),
  timestampHeader: Schema.OptionFromOptionalKey(Schema.NonEmptyString),
  maxSkewSeconds: Schema.OptionFromOptionalKey(PositiveIntSchema),
});
export type Ed25519PublicKeyVerify = typeof Ed25519PublicKeyVerifySchema.Type;

export const EdgeVerifySchema = Schema.Union([
  IpAllowlistFeedVerifySchema,
  IpAllowlistStaticVerifySchema,
  MtlsClientCertVerifySchema,
  Ed25519PublicKeyVerifySchema,
]);
export type EdgeVerify = typeof EdgeVerifySchema.Type;

/** Declarative edge handshake responder (evaluated only after `edgeVerify` succeeds). */
export const HeaderEqualsOkHandshakeSchema = Schema.Struct({
  type: Schema.Literal("header-equals-ok"),
  header: Schema.NonEmptyString,
  equals: Schema.NonEmptyString,
  responseBody: Schema.OptionFromOptionalKey(Schema.String),
  status: Schema.OptionFromOptionalKey(HttpStatusSchema),
});

export const JsonFieldEchoHandshakeSchema = Schema.Struct({
  type: Schema.Literal("json-field-echo"),
  matchField: Schema.NonEmptyString,
  matchEquals: Schema.Union([Schema.String, Schema.Number, Schema.Boolean]),
  echoField: Schema.NonEmptyString,
  responseField: Schema.OptionFromOptionalKey(Schema.NonEmptyString),
});

export const JsonLiteralHandshakeSchema = Schema.Struct({
  type: Schema.Literal("json-literal"),
  matchField: Schema.NonEmptyString,
  matchEquals: Schema.Union([Schema.String, Schema.Number, Schema.Boolean]),
  responseJson: Schema.Unknown,
  status: Schema.OptionFromOptionalKey(HttpStatusSchema),
});

export const HandshakeSchema = Schema.Union([HeaderEqualsOkHandshakeSchema, JsonFieldEchoHandshakeSchema, JsonLiteralHandshakeSchema]);
export type WebhookHandshake = typeof HandshakeSchema.Type;

/** Declarative field extractor for `routingKey` and `deliveryId`. */
export const FieldExtractorSchema = Schema.Union([
  Schema.Struct({
    source: Schema.Literal("header"),
    name: Schema.NonEmptyString,
  }),
  Schema.Struct({
    source: Schema.Literal("json"),
    path: Schema.NonEmptyString,
  }),
]);
export type FieldExtractor = typeof FieldExtractorSchema.Type;

/** Secret-free declarative webhook ingress descriptor published in `package.json` under `jive.connector.webhookIngress`. */
export const WebhookIngressDescriptorSchema = Schema.Struct({
  edgeVerify: EdgeVerifySchema,
  handshake: Schema.OptionFromOptionalKey(HandshakeSchema),
  routingKey: FieldExtractorSchema,
  deliveryId: FieldExtractorSchema,
  maxBodyBytes: Schema.OptionFromOptionalKey(BoundedBodyBytesSchema),
});
export type WebhookIngressDescriptor = typeof WebhookIngressDescriptorSchema.Type;

/** Cloudflare `request.cf.tlsClientAuth` subset relevant for mTLS SAN verification. */
export const TlsClientAuthInfoSchema = Schema.Struct({
  certVerified: Schema.String,
  certPresented: Schema.OptionFromOptionalKey(Schema.String),
  certSubjectDN: Schema.OptionFromOptionalKey(Schema.String),
  certSubjectAlternativeNames: Schema.OptionFromOptionalKey(Schema.Union([Schema.String, Schema.Array(Schema.String)])),
});
export type TlsClientAuthInfo = typeof TlsClientAuthInfoSchema.Type;

const IpAllowlistCacheRowSchema = Schema.Struct({
  cidrs_json: Schema.String,
});

const CidrListSchema = Schema.fromJsonString(Schema.Array(Schema.NonEmptyString));

const BLOCKED_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

/** Resolves effective maximum body size in bytes for a descriptor. */
export function resolveMaxBodyBytes(descriptor: WebhookIngressDescriptor): number {
  return Math.min(
    Option.getOrElse(descriptor.maxBodyBytes, () => DEFAULT_MAX_BODY_BYTES),
    HARD_MAX_BODY_BYTES,
  );
}

/** Returns true when `rawBody` fits within `maxBodyBytes`. */
export function checkBodySize(rawBody: Uint8Array, maxBodyBytes: number): boolean {
  return rawBody.byteLength <= Math.min(maxBodyBytes, HARD_MAX_BODY_BYTES);
}

/** Parses an IPv4 address string into a 32-bit unsigned BigInt, or `Option.none()` if invalid. */
export function parseIpv4(input: string): Option.Option<bigint> {
  const parts = input.split(".");
  if (parts.length !== 4) {
    return Option.none();
  }
  let value = 0n;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) {
      return Option.none();
    }
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) {
      return Option.none();
    }
    value = (value << 8n) | BigInt(octet);
  }
  return Option.some(value);
}

/** Parses an IPv6 address string (including compressed `::` and IPv4-mapped forms) into a 128-bit BigInt. */
export function parseIpv6(input: string): Option.Option<bigint> {
  const withoutZone = Option.getOrElse(Option.fromUndefinedOr(input.split("%")[0]), () => input);
  const doubleColonParts = withoutZone.split("::");
  if (doubleColonParts.length > 2) {
    return Option.none();
  }

  const expandSide = (side: string): Option.Option<ReadonlyArray<number>> => {
    if (side.length === 0) {
      return Option.some([]);
    }
    const rawGroups = side.split(":");
    const groups: Array<number> = [];
    for (let index = 0; index < rawGroups.length; index++) {
      const group = Option.getOrElse(Option.fromUndefinedOr(rawGroups[index]), () => "");
      if (group.includes(".")) {
        if (index !== rawGroups.length - 1) {
          return Option.none();
        }
        const maybeIpv4 = parseIpv4(group);
        if (Option.isNone(maybeIpv4)) {
          return Option.none();
        }
        groups.push(Number((maybeIpv4.value >> 16n) & 0xffffn));
        groups.push(Number(maybeIpv4.value & 0xffffn));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(group)) {
          return Option.none();
        }
        groups.push(Number.parseInt(group, 16));
      }
    }
    return Option.some(groups);
  };

  const leftRaw = Option.getOrElse(Option.fromUndefinedOr(doubleColonParts[0]), () => "");
  const maybeLeft = expandSide(leftRaw);
  if (Option.isNone(maybeLeft)) {
    return Option.none();
  }

  let fullGroups: ReadonlyArray<number>;
  if (doubleColonParts.length === 1) {
    if (maybeLeft.value.length !== 8) {
      return Option.none();
    }
    fullGroups = maybeLeft.value;
  } else {
    const rightRaw = Option.getOrElse(Option.fromUndefinedOr(doubleColonParts[1]), () => "");
    const maybeRight = expandSide(rightRaw);
    if (Option.isNone(maybeRight)) {
      return Option.none();
    }
    const missing = 8 - (maybeLeft.value.length + maybeRight.value.length);
    if (missing < 1) {
      return Option.none();
    }
    fullGroups = [...maybeLeft.value, ...Array.from({ length: missing }, () => 0), ...maybeRight.value];
  }

  let result = 0n;
  for (const group of fullGroups) {
    result = (result << 16n) | BigInt(group);
  }
  return Option.some(result);
}

interface ParsedIp {
  readonly family: 4 | 6;
  readonly value: bigint;
}

function parseIpAddress(rawIp: string): Option.Option<ParsedIp> {
  const trimmed = rawIp.trim();
  const maybeV4 = parseIpv4(trimmed);
  if (Option.isSome(maybeV4)) {
    return Option.some({ family: 4, value: maybeV4.value });
  }
  const maybeV6 = parseIpv6(trimmed);
  if (Option.isSome(maybeV6)) {
    // Normalize IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to IPv4 when checking IPv4 CIDRs as well.
    return Option.some({ family: 6, value: maybeV6.value });
  }
  return Option.none();
}

const IPV4_MAPPED_V6_PREFIX = 0xffffn << 32n;

function extractIpv4FromMappedV6(v6: bigint): Option.Option<bigint> {
  if (v6 >> 32n === 0xffffn) {
    return Option.some(v6 & 0xffffffffn);
  }
  return Option.none();
}

function matchesPrefix(ipValue: bigint, networkValue: bigint, bits: number, prefixLength: number): boolean {
  if (prefixLength === 0) {
    return true;
  }
  const shift = BigInt(bits - prefixLength);
  return ipValue >> shift === networkValue >> shift;
}

/** Returns true when `ip` (IPv4 or IPv6) falls within at least one valid CIDR (or exact IP) in `cidrs`. */
export function isIpInCidrs(ip: string, cidrs: ReadonlyArray<string>): boolean {
  const maybeParsedIp = parseIpAddress(ip);
  if (Option.isNone(maybeParsedIp)) {
    return false;
  }
  const parsedIp = maybeParsedIp.value;

  for (const rawCidr of cidrs) {
    const trimmedCidr = rawCidr.trim();
    if (trimmedCidr.length === 0) {
      continue;
    }
    const slashParts = trimmedCidr.split("/");
    if (slashParts.length > 2) {
      continue;
    }
    const networkPart = Option.getOrElse(Option.fromUndefinedOr(slashParts[0]), () => "");
    const maybeNetwork = parseIpAddress(networkPart);
    if (Option.isNone(maybeNetwork)) {
      continue;
    }
    const network = maybeNetwork.value;
    const totalBits = network.family === 4 ? 32 : 128;

    let prefixLength = totalBits;
    if (slashParts.length === 2) {
      const prefixText = Option.getOrElse(Option.fromUndefinedOr(slashParts[1]), () => "");
      if (!/^(?:0|[1-9][0-9]{0,2})$/.test(prefixText)) {
        continue;
      }
      prefixLength = Number.parseInt(prefixText, 10);
      if (prefixLength < 0 || prefixLength > totalBits) {
        continue;
      }
    }

    if (parsedIp.family === network.family) {
      if (matchesPrefix(parsedIp.value, network.value, totalBits, prefixLength)) {
        return true;
      }
      continue;
    }

    // Handle IPv4-mapped IPv6 client IP matching an IPv4 CIDR (and vice versa).
    if (parsedIp.family === 6 && network.family === 4) {
      const maybeMapped = extractIpv4FromMappedV6(parsedIp.value);
      if (Option.isSome(maybeMapped) && matchesPrefix(maybeMapped.value, network.value, 32, prefixLength)) {
        return true;
      }
    } else if (parsedIp.family === 4 && network.family === 6) {
      const mappedIp = IPV4_MAPPED_V6_PREFIX | parsedIp.value;
      if (matchesPrefix(mappedIp, network.value, 128, prefixLength)) {
        return true;
      }
    }
  }

  return false;
}

/** Verifies an Ed25519 signature over `rawBody` (or `${timestamp}${rawBody}` when `timestampHeader` is configured) via Web Crypto. */
export async function verifyEd25519Signature(input: {
  readonly config: Ed25519PublicKeyVerify;
  readonly headers: Headers;
  readonly rawBody: Uint8Array;
  readonly nowMs: number;
}): Promise<boolean> {
  const maybeSignatureHeader = Option.fromNullOr(input.headers.get(input.config.signatureHeader));
  if (Option.isNone(maybeSignatureHeader)) {
    return false;
  }

  const maybePublicKeyBytes = hexToBytes(input.config.publicKeyHex);
  if (Option.isNone(maybePublicKeyBytes) || maybePublicKeyBytes.value.byteLength !== 32) {
    return false;
  }

  const signatureFormat = Option.getOrElse(input.config.signatureFormat, () => "hex" as const);
  const maybeSignatureBytes = signatureFormat === "hex" ? hexToBytes(maybeSignatureHeader.value) : base64ToBytes(maybeSignatureHeader.value);
  if (Option.isNone(maybeSignatureBytes) || maybeSignatureBytes.value.byteLength !== 64) {
    return false;
  }

  let messageBytes: Uint8Array<ArrayBuffer>;
  if (Option.isSome(input.config.timestampHeader)) {
    const maybeTimestamp = Option.fromNullOr(input.headers.get(input.config.timestampHeader.value));
    if (Option.isNone(maybeTimestamp)) {
      return false;
    }
    const timestampText = maybeTimestamp.value.trim();
    if (!/^[0-9]+$/.test(timestampText)) {
      return false;
    }
    const timestampSeconds = Number.parseInt(timestampText, 10);
    const maxSkewSeconds = Option.getOrElse(input.config.maxSkewSeconds, () => DEFAULT_ED25519_MAX_SKEW_SECONDS);
    const nowSeconds = Math.floor(input.nowMs / 1000);
    if (Math.abs(nowSeconds - timestampSeconds) > maxSkewSeconds) {
      return false;
    }
    const prefixBytes = new TextEncoder().encode(timestampText);
    const combinedBuffer = new ArrayBuffer(prefixBytes.byteLength + input.rawBody.byteLength);
    messageBytes = new Uint8Array(combinedBuffer);
    messageBytes.set(prefixBytes, 0);
    messageBytes.set(input.rawBody, prefixBytes.byteLength);
  } else {
    const copyBuffer = new ArrayBuffer(input.rawBody.byteLength);
    messageBytes = new Uint8Array(copyBuffer);
    messageBytes.set(input.rawBody, 0);
  }

  try {
    const cryptoKey = await crypto.subtle.importKey("raw", maybePublicKeyBytes.value, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", cryptoKey, maybeSignatureBytes.value, messageBytes);
  } catch {
    return false;
  }
}

function extractClientCertSans(info: TlsClientAuthInfo): ReadonlyArray<string> {
  const candidates: Array<string> = [];

  if (Option.isSome(info.certSubjectAlternativeNames)) {
    const rawSans = info.certSubjectAlternativeNames.value;
    const items = typeof rawSans === "string" ? rawSans.split(",") : rawSans;
    for (const item of items) {
      const cleaned = item
        .trim()
        .replace(/^(?:DNS|URI|email|IP):/i, "")
        .trim()
        .toLowerCase();
      if (cleaned.length > 0) {
        candidates.push(cleaned);
      }
    }
  }

  if (Option.isSome(info.certSubjectDN)) {
    for (const part of info.certSubjectDN.value.split(",")) {
      const trimmed = part.trim();
      const maybeCn = Option.flatMap(Option.fromNullOr(/^CN=(.+)$/i.exec(trimmed)), (found) => Option.fromUndefinedOr(found[1]));
      if (Option.isSome(maybeCn)) {
        const normalizedCn = maybeCn.value.trim().toLowerCase();
        if (normalizedCn.length > 0) {
          candidates.push(normalizedCn);
        }
      }
    }
  }

  return candidates;
}

function sanMatchesAllowed(candidate: string, allowedPattern: string): boolean {
  const normalizedAllowed = allowedPattern.trim().toLowerCase();
  if (normalizedAllowed.startsWith("*.")) {
    const suffix = normalizedAllowed.slice(1);
    return candidate.endsWith(suffix) && candidate.length > suffix.length && !candidate.slice(0, -suffix.length).includes(".");
  }
  return candidate === normalizedAllowed;
}

/** Verifies Cloudflare `request.cf.tlsClientAuth` status and SAN/CN allowlist membership. */
export function verifyMtlsClientCert(maybeTlsClientAuth: Option.Option<TlsClientAuthInfo>, allowedSans: ReadonlyArray<string>): boolean {
  if (Option.isNone(maybeTlsClientAuth)) {
    return false;
  }
  const info = maybeTlsClientAuth.value;
  if (info.certVerified !== "SUCCESS") {
    return false;
  }
  if (Option.isSome(info.certPresented) && info.certPresented.value !== "1") {
    return false;
  }
  const certSans = extractClientCertSans(info);
  if (certSans.length === 0) {
    return false;
  }
  return certSans.some((san) => allowedSans.some((allowed) => sanMatchesAllowed(san, allowed)));
}

/** Safely extracts a nested value from decoded JSON via a dot-separated path (supporting object keys and array indices). */
export function extractJsonDotPath(value: unknown, path: string): Option.Option<unknown> {
  const segments = path.split(".").filter((segment) => segment.length > 0);
  if (segments.length === 0) {
    return Option.none();
  }
  let current: unknown = value;
  for (const segment of segments) {
    if (BLOCKED_PATH_SEGMENTS.has(segment)) {
      return Option.none();
    }
    if (Array.isArray(current)) {
      if (!/^(?:0|[1-9][0-9]*)$/.test(segment)) {
        return Option.none();
      }
      const index = Number.parseInt(segment, 10);
      const maybeElement = Option.fromUndefinedOr(current[index]);
      if (Option.isNone(maybeElement)) {
        return Option.none();
      }
      current = maybeElement.value;
      continue;
    }
    if (Predicate.isObject(current) && Object.hasOwn(current, segment)) {
      const maybeNext = Option.fromUndefinedOr(current[segment]);
      if (Option.isNone(maybeNext)) {
        return Option.none();
      }
      current = maybeNext.value;
      continue;
    }
    return Option.none();
  }
  return Option.some(current);
}

/** Converts a JSON leaf (`string`, `number`, or `boolean`) into a non-empty string key. */
export function jsonLeafToNonEmptyString(value: unknown): Option.Option<string> {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? Option.some(trimmed) : Option.none();
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return Option.some(String(value));
  }
  if (typeof value === "boolean") {
    return Option.some(String(value));
  }
  return Option.none();
}

/** Extracts a non-empty string key (`routingKey` or `deliveryId`) from HTTP headers or parsed JSON body. */
export function extractKeyValue(extractor: FieldExtractor, headers: Headers, maybeParsedBody: Option.Option<unknown>): Option.Option<string> {
  if (extractor.source === "header") {
    return Option.flatMap(Option.fromNullOr(headers.get(extractor.name)), (raw) => {
      const trimmed = raw.trim();
      return trimmed.length > 0 ? Option.some(trimmed) : Option.none();
    });
  }
  return Option.flatMap(maybeParsedBody, (body) => Option.flatMap(extractJsonDotPath(body, extractor.path), jsonLeafToNonEmptyString));
}

/** Evaluates an optional declarative handshake rule, returning a `Response` when matched or `Option.none()` for normal events. */
export function evaluateHandshake(descriptor: WebhookIngressDescriptor, headers: Headers, maybeParsedBody: Option.Option<unknown>): Option.Option<Response> {
  if (Option.isNone(descriptor.handshake)) {
    return Option.none();
  }
  const handshake = descriptor.handshake.value;

  switch (handshake.type) {
    case "header-equals-ok": {
      const maybeHeader = Option.fromNullOr(headers.get(handshake.header));
      if (Option.isNone(maybeHeader) || maybeHeader.value.trim() !== handshake.equals) {
        return Option.none();
      }
      const status = Option.getOrElse(handshake.status, () => 200);
      const body = Option.getOrElse(handshake.responseBody, () => "ok");
      return Option.some(new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8" } }));
    }

    case "json-field-echo": {
      if (Option.isNone(maybeParsedBody)) {
        return Option.none();
      }
      const maybeMatched = extractJsonDotPath(maybeParsedBody.value, handshake.matchField);
      if (Option.isNone(maybeMatched) || maybeMatched.value !== handshake.matchEquals) {
        return Option.none();
      }
      const maybeEchoValue = extractJsonDotPath(maybeParsedBody.value, handshake.echoField);
      if (Option.isNone(maybeEchoValue)) {
        return Option.none();
      }
      if (Option.isSome(handshake.responseField)) {
        return Option.some(jsonResponse({ [handshake.responseField.value]: maybeEchoValue.value }, 200));
      }
      const maybeText = jsonLeafToNonEmptyString(maybeEchoValue.value);
      const textBody = Option.getOrElse(maybeText, () => JSON.stringify(maybeEchoValue.value));
      return Option.some(new Response(textBody, { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } }));
    }

    case "json-literal": {
      if (Option.isNone(maybeParsedBody)) {
        return Option.none();
      }
      const maybeMatched = extractJsonDotPath(maybeParsedBody.value, handshake.matchField);
      if (Option.isNone(maybeMatched) || maybeMatched.value !== handshake.matchEquals) {
        return Option.none();
      }
      const status = Option.getOrElse(handshake.status, () => 200);
      return Option.some(jsonResponse(handshake.responseJson, status));
    }
  }
}

/** Verifies an incoming webhook request against the connector's secret-free `edgeVerify` rule. */
export function verifyEdgeIngress(input: {
  readonly db: EdgeDb;
  readonly descriptor: WebhookIngressDescriptor;
  readonly headers: Headers;
  readonly rawBody: Uint8Array;
  readonly maybeClientIp: Option.Option<string>;
  readonly maybeTlsClientAuth: Option.Option<TlsClientAuthInfo>;
  readonly nowMs: number;
}): Effect.Effect<boolean, string> {
  const { edgeVerify } = input.descriptor;

  switch (edgeVerify.type) {
    case "ip-allowlist-static":
      return Effect.succeed(Option.exists(input.maybeClientIp, (ip) => isIpInCidrs(ip, edgeVerify.cidrs)));

    case "ip-allowlist-feed":
      return Effect.gen(function* () {
        if (Option.isNone(input.maybeClientIp)) {
          return false;
        }
        const maybeRow = yield* input.db.queryFirst(
          "SELECT cidrs_json FROM ip_allowlist_cache WHERE feed_url = ?",
          [edgeVerify.feedUrl],
          IpAllowlistCacheRowSchema,
        );
        if (Option.isNone(maybeRow)) {
          return false;
        }
        const maybeCidrs = Schema.decodeUnknownOption(CidrListSchema)(maybeRow.value.cidrs_json);
        if (Option.isNone(maybeCidrs)) {
          return false;
        }
        return isIpInCidrs(input.maybeClientIp.value, maybeCidrs.value);
      });

    case "mtls-client-cert":
      return Effect.succeed(verifyMtlsClientCert(input.maybeTlsClientAuth, edgeVerify.allowedSans));

    case "ed25519-public-key":
      return Effect.promise(() =>
        verifyEd25519Signature({
          config: edgeVerify,
          headers: input.headers,
          rawBody: input.rawBody,
          nowMs: input.nowMs,
        }),
      );
  }
}
