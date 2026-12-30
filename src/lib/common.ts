import { Option } from "effect";

/** Strict lowercase RFC-4122 UUID pattern (versions 1-5, RFC-4122 variant 8/9/a/b). */
export const RFC4122_LOWERCASE_UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Valid connector slug pattern: lowercase alphanumeric segments separated by single hyphens. */
export const CONNECTOR_SLUG_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

/** Injectable HTTP fetch function matching the standard Fetch API surface used by edge workers. */
export type EdgeFetch = (input: string | URL | Request, init: RequestInit) => Promise<Response>;

/** Returns true when `value` is a strictly lowercase RFC-4122 UUID. */
export function isValidOrgUuid(value: string): boolean {
  return RFC4122_LOWERCASE_UUID_PATTERN.test(value);
}

/** Returns true when `value` is a valid lowercase kebab-case connector slug. */
export function isValidConnectorSlug(value: string): boolean {
  return value.length > 0 && value.length <= 63 && CONNECTOR_SLUG_PATTERN.test(value);
}

/** Returns true when `value` is a valid `https://` URL with no embedded whitespace or credentials. */
export function isSafeHttpsUrl(value: string): boolean {
  if (!URL.canParse(value) || /\s/.test(value)) {
    return false;
  }
  const parsed = new URL(value);
  return parsed.protocol === "https:" && parsed.username.length === 0 && parsed.password.length === 0;
}

/** Constant-time byte comparison for bearer tokens and MACs. */
export function constantTimeEqual(left: string, right: string): boolean {
  const encoder = new TextEncoder();
  const leftBytes = encoder.encode(left);
  const rightBytes = encoder.encode(right);
  const maxLength = Math.max(leftBytes.length, rightBytes.length);
  let diff = leftBytes.length ^ rightBytes.length;
  for (let index = 0; index < maxLength; index++) {
    const leftByte = Option.getOrElse(Option.fromUndefinedOr(leftBytes[index]), () => 0);
    const rightByte = Option.getOrElse(Option.fromUndefinedOr(rightBytes[index]), () => 0);
    diff |= leftByte ^ rightByte;
  }
  return diff === 0;
}

/** Extracts a Bearer token from an `Authorization` header value, returning `Option.none()` when absent or malformed. */
export function extractBearerToken(headers: Headers): Option.Option<string> {
  const maybeAuth = Option.fromNullOr(headers.get("authorization"));
  if (Option.isNone(maybeAuth)) {
    return Option.none();
  }
  return Option.flatMap(Option.fromNullOr(/^Bearer\s+(\S+)$/i.exec(maybeAuth.value.trim())), (found) => Option.fromUndefinedOr(found[1]));
}

/** Decodes an even-length hexadecimal string into bytes; returns `Option.none()` on invalid hex. */
export function hexToBytes(hex: string): Option.Option<Uint8Array<ArrayBuffer>> {
  const normalized = hex.trim();
  if (normalized.length === 0 || normalized.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(normalized)) {
    return Option.none();
  }
  const buffer = new ArrayBuffer(normalized.length / 2);
  const bytes = new Uint8Array(buffer);
  for (let index = 0; index < bytes.length; index++) {
    const pair = normalized.slice(index * 2, index * 2 + 2);
    bytes[index] = Number.parseInt(pair, 16);
  }
  return Option.some(bytes);
}

/** Encodes raw bytes to lowercase hexadecimal. */
export function bytesToHex(bytes: Uint8Array): string {
  let output = "";
  for (const byte of bytes) {
    output += byte.toString(16).padStart(2, "0");
  }
  return output;
}

/** Decodes standard or URL-safe base64 into bytes; returns `Option.none()` on malformed input. */
export function base64ToBytes(encoded: string): Option.Option<Uint8Array<ArrayBuffer>> {
  const trimmed = encoded.replace(/\s+/g, "");
  if (trimmed.length === 0) {
    return Option.none();
  }
  const standard = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  const remainder = standard.length % 4;
  if (remainder === 1) {
    return Option.none();
  }
  const padded = remainder === 0 ? standard : `${standard}${"=".repeat(4 - remainder)}`;
  try {
    const binary = atob(padded);
    const buffer = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buffer);
    for (let index = 0; index < binary.length; index++) {
      bytes[index] = binary.charCodeAt(index);
    }
    return Option.some(bytes);
  } catch {
    return Option.none();
  }
}

/** Encodes raw bytes to standard base64. */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** Encodes a UTF-8 string to standard base64. */
export function utf8ToBase64(value: string): string {
  return bytesToBase64(new TextEncoder().encode(value));
}

/** Decodes a standard base64 string (ignoring GitHub Contents API embedded newlines) to UTF-8. */
export function base64ToUtf8(encoded: string): Option.Option<string> {
  return Option.map(base64ToBytes(encoded), (bytes) => new TextDecoder().decode(bytes));
}

/** Computes a lowercase hex SHA-256 digest of `bytes` using Web Crypto. */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return bytesToHex(new Uint8Array(digest));
}

/** Builds a JSON HTTP response with `content-type: application/json; charset=utf-8`. */
export function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
    },
  });
}

/** Safely reads an unknown runtime binding value as a trimmed non-empty string. */
export function readNonEmptyEnvString(value: unknown): Option.Option<string> {
  if (typeof value !== "string") {
    return Option.none();
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? Option.some(trimmed) : Option.none();
}
