import { Effect, Option, Predicate, Schema } from "effect";
import { base64ToBytes, hexToBytes, isSafeHttpsUrl, isValidConnectorSlug, jsonResponse } from "./common";
import type { EdgeDb } from "./d1";

/** Maximum accepted webhook request body size (10 MiB), matching `jive-abstract-connector@0.29.0` `MAX_WEBHOOK_BODY_BYTES`. */
export const HARD_MAX_BODY_BYTES = 10_485_760;

/** Default Ed25519 signature replay window in seconds (5 minutes). */
export const DEFAULT_ED25519_MAX_SKEW_SECONDS = 300;

const HTTP_HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const DECIMAL_NON_NEGATIVE_PATTERN = /^(?:0|[1-9][0-9]*)$/;
const HEX_ED25519_PUBLIC_KEY_PATTERN = /^[0-9a-fA-F]{64}$/;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BLOCKED_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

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

/** Returns true when `value` is a valid IPv4 or IPv6 CIDR (`<address>/<prefix>`). */
export function isValidCidr(value: string): boolean {
  const parts = value.split("/");
  if (parts.length !== 2) {
    return false;
  }
  const address = Option.getOrElse(Option.fromUndefinedOr(parts[0]), () => "");
  const prefixText = Option.getOrElse(Option.fromUndefinedOr(parts[1]), () => "");
  if (!DECIMAL_NON_NEGATIVE_PATTERN.test(prefixText)) {
    return false;
  }
  const prefix = Number(prefixText);
  if (Option.isSome(parseIpv4(address))) {
    return prefix >= 0 && prefix <= 32;
  }
  if (Option.isSome(parseIpv6(address))) {
    return prefix >= 0 && prefix <= 128;
  }
  return false;
}

/** Returns true when `value` is a 64-character hex raw Ed25519 public key or base64-encoded 32-byte raw / 44-byte SPKI key. */
export function isValidEd25519PublicKey(value: string): boolean {
  if (HEX_ED25519_PUBLIC_KEY_PATTERN.test(value)) {
    return true;
  }
  if (value.length === 0 || !BASE64_PATTERN.test(value)) {
    return false;
  }
  try {
    const byteLength = atob(value).length;
    return byteLength === 32 || byteLength === 44;
  } catch {
    return false;
  }
}

const ConnectorSlugSchema = Schema.String.check(
  Schema.makeFilter((value) => (isValidConnectorSlug(value) ? true : `connector slug ${JSON.stringify(value)} must be a lowercase kebab-case slug`)),
);

const HttpHeaderNameSchema = Schema.String.check(
  Schema.makeFilter((value) => (HTTP_HEADER_NAME_PATTERN.test(value) ? true : `${JSON.stringify(value)} is not a valid HTTP header name`)),
);

const NonBlankStringSchema = Schema.String.check(Schema.makeFilter((value) => (value.trim().length > 0 ? true : "must be a non-empty string")));

const SafeJsonPathSegmentSchema = Schema.String.check(
  Schema.makeFilter((value) => {
    if (value.trim().length === 0) return "JSON path segment must be a non-empty string";
    if (BLOCKED_PATH_SEGMENTS.has(value)) return `JSON path segment ${JSON.stringify(value)} is forbidden`;
    return true;
  }),
);

const NonEmptyJsonPathSchema = Schema.NonEmptyArray(SafeJsonPathSegmentSchema);

const SafeHttpsUrlSchema = Schema.String.check(
  Schema.makeFilter((url) => (isSafeHttpsUrl(url) ? true : `"${url}" must be a valid https:// URL without credentials`)),
);

const PositiveIntSchema = Schema.Int.check(Schema.isGreaterThan(0));

const CidrSchema = Schema.String.check(Schema.makeFilter((value) => (isValidCidr(value) ? true : `${JSON.stringify(value)} is not a valid IPv4 or IPv6 CIDR`)));

const SanSchema = Schema.String.check(
  Schema.makeFilter((value) =>
    value.length > 0 && value.trim() === value && !/\s/.test(value)
      ? true
      : `mTLS allowed SAN ${JSON.stringify(value)} must be a non-empty string without whitespace`,
  ),
);

const Ed25519PublicKeySchema = Schema.String.check(
  Schema.makeFilter((value) =>
    isValidEd25519PublicKey(value)
      ? true
      : "ed25519-public-key publicKey must be a 64-character hex string or a base64-encoded 32-byte raw / 44-byte SPKI Ed25519 public key",
  ),
);

const MatchValueSchema = Schema.Union([Schema.String, Schema.Finite, Schema.Boolean]);

const BoundedBodyBytesSchema = Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: HARD_MAX_BODY_BYTES }));

/** Secret-free dynamic IP allowlist fetched over HTTPS (matching `jive-abstract-connector@0.29.0`). */
export const IpAllowlistFeedVerifySchema = Schema.Struct({
  kind: Schema.Literal("ip-allowlist-feed"),
  url: SafeHttpsUrlSchema,
  jsonPath: NonEmptyJsonPathSchema,
  refreshIntervalSeconds: PositiveIntSchema,
});
export type IpAllowlistFeedVerify = typeof IpAllowlistFeedVerifySchema.Type;

/** Secret-free static IPv4/IPv6 CIDR allowlist (matching `jive-abstract-connector@0.29.0`). */
export const IpAllowlistStaticVerifySchema = Schema.Struct({
  kind: Schema.Literal("ip-allowlist-static"),
  cidrs: Schema.NonEmptyArray(CidrSchema),
});
export type IpAllowlistStaticVerify = typeof IpAllowlistStaticVerifySchema.Type;

/** Secret-free mTLS client certificate SAN allowlist (matching `jive-abstract-connector@0.29.0`). */
export const MtlsClientCertVerifySchema = Schema.Struct({
  kind: Schema.Literal("mtls-client-cert"),
  allowedSans: Schema.NonEmptyArray(SanSchema),
});
export type MtlsClientCertVerify = typeof MtlsClientCertVerifySchema.Type;

/** Secret-free Ed25519 public-key signature verification (matching `jive-abstract-connector@0.29.0`). */
export const Ed25519PublicKeyVerifySchema = Schema.Struct({
  kind: Schema.Literal("ed25519-public-key"),
  signatureHeader: HttpHeaderNameSchema,
  timestampHeader: HttpHeaderNameSchema,
  encoding: Schema.Literals(["hex", "base64"]),
  signedTemplate: NonBlankStringSchema,
  publicKey: Ed25519PublicKeySchema,
});
export type Ed25519PublicKeyVerify = typeof Ed25519PublicKeyVerifySchema.Type;

/** One non-secret edge anti-spam verification rule enforced by `webhook.api.jive.sh`. */
export const EdgeVerificationRuleSchema = Schema.Union([
  IpAllowlistFeedVerifySchema,
  IpAllowlistStaticVerifySchema,
  MtlsClientCertVerifySchema,
  Ed25519PublicKeyVerifySchema,
]);
export type EdgeVerificationRule = typeof EdgeVerificationRuleSchema.Type;

/** Edge verification accepts either a single rule or a non-empty list of rules to combine (logical AND). */
export const EdgeVerifySchema = Schema.Union([EdgeVerificationRuleSchema, Schema.NonEmptyArray(EdgeVerificationRuleSchema)]);
export type EdgeVerify = typeof EdgeVerifySchema.Type;

/** Declarative edge handshake responder (evaluated only after `edgeVerify` succeeds). */
export const HeaderEqualsOkHandshakeSchema = Schema.Struct({
  kind: Schema.Literal("header-equals-ok"),
  header: HttpHeaderNameSchema,
  value: NonBlankStringSchema,
});

export const JsonFieldEchoHandshakeSchema = Schema.Struct({
  kind: Schema.Literal("json-field-echo"),
  matchPath: NonEmptyJsonPathSchema,
  matchValue: MatchValueSchema,
  echoPath: NonEmptyJsonPathSchema,
});

export const JsonLiteralHandshakeSchema = Schema.Struct({
  kind: Schema.Literal("json-literal"),
  matchPath: NonEmptyJsonPathSchema,
  matchValue: MatchValueSchema,
  responseBody: Schema.Record(Schema.String, Schema.Unknown),
});

export const HandshakeSchema = Schema.Union([HeaderEqualsOkHandshakeSchema, JsonFieldEchoHandshakeSchema, JsonLiteralHandshakeSchema]);
export type WebhookHandshake = typeof HandshakeSchema.Type;

/** Declarative field extractor for `routingKey` and `deliveryId` (matching `jive-abstract-connector@0.29.0`). */
export const FieldExtractorSchema = Schema.Union([
  Schema.Struct({
    from: Schema.Literal("header"),
    name: HttpHeaderNameSchema,
  }),
  Schema.Struct({
    from: Schema.Literal("jsonPath"),
    path: NonEmptyJsonPathSchema,
  }),
]);
export type FieldExtractor = typeof FieldExtractorSchema.Type;

/** Secret-free declarative webhook ingress descriptor published in `package.json` under `jive.connector.webhookIngress`. */
export const WebhookIngressDescriptorSchema = Schema.Struct({
  connector: ConnectorSlugSchema,
  edgeVerify: EdgeVerifySchema,
  handshake: Schema.OptionFromOptionalKey(HandshakeSchema),
  routingKey: FieldExtractorSchema,
  deliveryId: FieldExtractorSchema,
  maxBodyBytes: BoundedBodyBytesSchema,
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

function isEdgeVerificationRuleArray(value: EdgeVerify): value is readonly [EdgeVerificationRule, ...Array<EdgeVerificationRule>] {
  return Array.isArray(value);
}

/** Normalizes `descriptor.edgeVerify` into a non-empty array of verification rules. */
export function edgeVerificationRulesOf(descriptor: Pick<WebhookIngressDescriptor, "edgeVerify">): ReadonlyArray<EdgeVerificationRule> {
  return isEdgeVerificationRuleArray(descriptor.edgeVerify) ? descriptor.edgeVerify : [descriptor.edgeVerify];
}

/** Resolves effective maximum body size in bytes for a descriptor. */
export function resolveMaxBodyBytes(descriptor: WebhookIngressDescriptor): number {
  return Math.min(descriptor.maxBodyBytes, HARD_MAX_BODY_BYTES);
}

/** Returns true when `rawBody` fits within `maxBodyBytes`. */
export function checkBodySize(rawBody: Uint8Array, maxBodyBytes: number): boolean {
  return rawBody.byteLength <= Math.min(maxBodyBytes, HARD_MAX_BODY_BYTES);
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

function decodeEd25519PublicKey(publicKey: string): Option.Option<{ readonly format: "raw" | "spki"; readonly bytes: Uint8Array<ArrayBuffer> }> {
  if (HEX_ED25519_PUBLIC_KEY_PATTERN.test(publicKey)) {
    return Option.map(hexToBytes(publicKey), (bytes) => ({ format: "raw" as const, bytes }));
  }
  const maybeBase64 = base64ToBytes(publicKey);
  if (Option.isNone(maybeBase64)) {
    return Option.none();
  }
  if (maybeBase64.value.byteLength === 32) {
    return Option.some({ format: "raw" as const, bytes: maybeBase64.value });
  }
  if (maybeBase64.value.byteLength === 44) {
    return Option.some({ format: "spki" as const, bytes: maybeBase64.value });
  }
  return Option.none();
}

const SIGNED_TEMPLATE_TOKEN_PATTERN = /\$\{(timestamp|body)\}|\{(timestamp|body)\}/g;

/** Builds exact signed message bytes from `signedTemplate`, substituting `${timestamp}`/`{timestamp}` and `${body}`/`{body}` in one pass. */
export function renderSignedTemplate(signedTemplate: string, timestamp: string, rawBody: Uint8Array): Uint8Array<ArrayBuffer> {
  const encoder = new TextEncoder();
  const timestampBytes = encoder.encode(timestamp);
  const chunks: Array<Uint8Array> = [];
  let cursor = 0;

  for (const match of signedTemplate.matchAll(SIGNED_TEMPLATE_TOKEN_PATTERN)) {
    const matchIndex = Option.getOrElse(Option.fromUndefinedOr(match.index), () => cursor);
    if (matchIndex > cursor) {
      chunks.push(encoder.encode(signedTemplate.slice(cursor, matchIndex)));
    }
    const token = Option.getOrElse(
      Option.orElse(Option.fromUndefinedOr(match[1]), () => Option.fromUndefinedOr(match[2])),
      () => "",
    );
    if (token === "timestamp") {
      chunks.push(timestampBytes);
    } else if (token === "body") {
      chunks.push(rawBody);
    }
    cursor = matchIndex + match[0].length;
  }

  if (cursor < signedTemplate.length) {
    chunks.push(encoder.encode(signedTemplate.slice(cursor)));
  }

  let totalLength = 0;
  for (const chunk of chunks) {
    totalLength += chunk.byteLength;
  }
  const combined = new Uint8Array(new ArrayBuffer(totalLength));
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

/** Verifies an Ed25519 signature over `signedTemplate` interpolated with `timestampHeader` and `rawBody` via Web Crypto. */
export async function verifyEd25519Signature(input: {
  readonly config: Ed25519PublicKeyVerify;
  readonly headers: Headers;
  readonly rawBody: Uint8Array;
  readonly nowMs: number;
  readonly maybeMaxSkewSeconds: Option.Option<number>;
}): Promise<boolean> {
  const maybeSignatureHeader = Option.fromNullOr(input.headers.get(input.config.signatureHeader));
  if (Option.isNone(maybeSignatureHeader)) {
    return false;
  }

  const maybeKey = decodeEd25519PublicKey(input.config.publicKey);
  if (Option.isNone(maybeKey)) {
    return false;
  }

  const maybeSignatureBytes = input.config.encoding === "hex" ? hexToBytes(maybeSignatureHeader.value) : base64ToBytes(maybeSignatureHeader.value);
  if (Option.isNone(maybeSignatureBytes) || maybeSignatureBytes.value.byteLength !== 64) {
    return false;
  }

  const maybeTimestamp = Option.fromNullOr(input.headers.get(input.config.timestampHeader));
  if (Option.isNone(maybeTimestamp)) {
    return false;
  }
  const timestampText = maybeTimestamp.value.trim();
  if (!/^[0-9]+$/.test(timestampText)) {
    return false;
  }
  const timestampSeconds = Number.parseInt(timestampText, 10);
  const maxSkewSeconds = Option.getOrElse(input.maybeMaxSkewSeconds, () => DEFAULT_ED25519_MAX_SKEW_SECONDS);
  const nowSeconds = Math.floor(input.nowMs / 1000);
  if (Math.abs(nowSeconds - timestampSeconds) > maxSkewSeconds) {
    return false;
  }

  const messageBytes = renderSignedTemplate(input.config.signedTemplate, timestampText, input.rawBody);

  try {
    const cryptoKey = await crypto.subtle.importKey(maybeKey.value.format, maybeKey.value.bytes, { name: "Ed25519" }, false, ["verify"]);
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

/** Safely extracts a nested value from decoded JSON via path segments (supporting object keys and array indices). */
export function extractJsonPath(value: unknown, segments: ReadonlyArray<string>): Option.Option<unknown> {
  if (segments.length === 0) {
    return Option.none();
  }
  let current: unknown = value;
  for (const segment of segments) {
    if (segment.length === 0 || BLOCKED_PATH_SEGMENTS.has(segment)) {
      return Option.none();
    }
    if (Array.isArray(current)) {
      if (!DECIMAL_NON_NEGATIVE_PATTERN.test(segment)) {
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
  if (extractor.from === "header") {
    return Option.flatMap(Option.fromNullOr(headers.get(extractor.name)), (raw) => {
      const trimmed = raw.trim();
      return trimmed.length > 0 ? Option.some(trimmed) : Option.none();
    });
  }
  return Option.flatMap(maybeParsedBody, (body) => Option.flatMap(extractJsonPath(body, extractor.path), jsonLeafToNonEmptyString));
}

/** Evaluates an optional declarative handshake rule, returning a `Response` when matched or `Option.none()` for normal events. */
export function evaluateHandshake(descriptor: WebhookIngressDescriptor, headers: Headers, maybeParsedBody: Option.Option<unknown>): Option.Option<Response> {
  if (Option.isNone(descriptor.handshake)) {
    return Option.none();
  }
  const handshake = descriptor.handshake.value;

  switch (handshake.kind) {
    case "header-equals-ok": {
      const maybeHeader = Option.fromNullOr(headers.get(handshake.header));
      if (Option.isNone(maybeHeader) || maybeHeader.value.trim() !== handshake.value) {
        return Option.none();
      }
      return Option.some(new Response("ok", { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } }));
    }

    case "json-field-echo": {
      if (Option.isNone(maybeParsedBody)) {
        return Option.none();
      }
      const maybeMatched = extractJsonPath(maybeParsedBody.value, handshake.matchPath);
      if (Option.isNone(maybeMatched) || maybeMatched.value !== handshake.matchValue) {
        return Option.none();
      }
      const maybeEchoValue = extractJsonPath(maybeParsedBody.value, handshake.echoPath);
      if (Option.isNone(maybeEchoValue)) {
        return Option.none();
      }
      const echoValue = maybeEchoValue.value;
      const textBody =
        typeof echoValue === "string"
          ? echoValue
          : typeof echoValue === "number" || typeof echoValue === "boolean"
            ? String(echoValue)
            : JSON.stringify(echoValue);
      return Option.some(new Response(textBody, { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } }));
    }

    case "json-literal": {
      if (Option.isNone(maybeParsedBody)) {
        return Option.none();
      }
      const maybeMatched = extractJsonPath(maybeParsedBody.value, handshake.matchPath);
      if (Option.isNone(maybeMatched) || maybeMatched.value !== handshake.matchValue) {
        return Option.none();
      }
      return Option.some(jsonResponse(handshake.responseBody, 200));
    }
  }
}

function verifySingleEdgeRule(input: {
  readonly db: EdgeDb;
  readonly rule: EdgeVerificationRule;
  readonly headers: Headers;
  readonly rawBody: Uint8Array;
  readonly maybeClientIp: Option.Option<string>;
  readonly maybeTlsClientAuth: Option.Option<TlsClientAuthInfo>;
  readonly nowMs: number;
}): Effect.Effect<boolean, string> {
  const { rule } = input;

  switch (rule.kind) {
    case "ip-allowlist-static":
      return Effect.succeed(Option.exists(input.maybeClientIp, (ip) => isIpInCidrs(ip, rule.cidrs)));

    case "ip-allowlist-feed":
      return Effect.gen(function* () {
        if (Option.isNone(input.maybeClientIp)) {
          return false;
        }
        const maybeRow = yield* input.db.queryFirst("SELECT cidrs_json FROM ip_allowlist_cache WHERE feed_url = ?", [rule.url], IpAllowlistCacheRowSchema);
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
      return Effect.succeed(verifyMtlsClientCert(input.maybeTlsClientAuth, rule.allowedSans));

    case "ed25519-public-key":
      return Effect.promise(() =>
        verifyEd25519Signature({
          config: rule,
          headers: input.headers,
          rawBody: input.rawBody,
          nowMs: input.nowMs,
          maybeMaxSkewSeconds: Option.none(),
        }),
      );
  }
}

/** Verifies an incoming webhook request against all secret-free `edgeVerify` rules declared on the connector descriptor. */
export function verifyEdgeIngress(input: {
  readonly db: EdgeDb;
  readonly descriptor: WebhookIngressDescriptor;
  readonly headers: Headers;
  readonly rawBody: Uint8Array;
  readonly maybeClientIp: Option.Option<string>;
  readonly maybeTlsClientAuth: Option.Option<TlsClientAuthInfo>;
  readonly nowMs: number;
}): Effect.Effect<boolean, string> {
  return Effect.gen(function* () {
    const rules = edgeVerificationRulesOf(input.descriptor);
    for (const rule of rules) {
      const passed = yield* verifySingleEdgeRule({
        db: input.db,
        rule,
        headers: input.headers,
        rawBody: input.rawBody,
        maybeClientIp: input.maybeClientIp,
        maybeTlsClientAuth: input.maybeTlsClientAuth,
        nowMs: input.nowMs,
      });
      if (!passed) {
        return false;
      }
    }
    return true;
  });
}
