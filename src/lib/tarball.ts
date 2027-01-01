import { Effect, Option } from "effect";
import { bytesToBase64, constantTimeEqual } from "./common";

/** Maximum accepted compressed `.tgz` tarball size (10 MiB). */
export const MAX_TARBALL_COMPRESSED_BYTES = 10_485_760;

/** Maximum accepted decompressed `.tar` byte size (32 MiB) to guard against gzip bombs. */
export const MAX_TARBALL_DECOMPRESSED_BYTES = 33_554_432;

const TAR_BLOCK_SIZE = 512;
const SUBRESOURCE_INTEGRITY_PATTERN = /^(sha256|sha512)-([A-Za-z0-9+/]+=*)$/;

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

/**
 * Normalizes a tar entry path relative to the npm package root (stripping leading `./` and `package/`),
 * rejecting absolute paths, backslashes, NUL bytes, and `..` traversal segments.
 */
export function normalizeTarballPath(rawPath: string): Option.Option<string> {
  if (rawPath.length === 0 || rawPath.includes("\0") || rawPath.includes("\\")) {
    return Option.none();
  }
  let cleaned = rawPath;
  while (cleaned.startsWith("./")) {
    cleaned = cleaned.slice(2);
  }
  if (cleaned.startsWith("/")) {
    return Option.none();
  }
  if (cleaned.startsWith("package/")) {
    cleaned = cleaned.slice("package/".length);
  }
  const segments = cleaned.split("/").filter((segment) => segment.length > 0);
  if (segments.length === 0) {
    return Option.none();
  }
  for (const segment of segments) {
    if (segment === "." || segment === "..") {
      return Option.none();
    }
  }
  return Option.some(segments.join("/"));
}

/** Verifies an npm `dist.integrity` Subresource Integrity string (`sha512-...` or `sha256-...`) in constant time. */
export function verifySubresourceIntegrity(bytes: Uint8Array, integrity: string): Effect.Effect<void, string> {
  return Effect.gen(function* () {
    const trimmed = integrity.trim();
    const maybeMatch = Option.fromNullOr(SUBRESOURCE_INTEGRITY_PATTERN.exec(trimmed));
    if (Option.isNone(maybeMatch)) {
      return yield* Effect.fail(`Unsupported tarball integrity format "${trimmed}" (expected sha512-<base64> or sha256-<base64>)`);
    }
    const algorithmTag = Option.getOrElse(Option.fromUndefinedOr(maybeMatch.value[1]), () => "");
    const expectedBase64 = Option.getOrElse(Option.fromUndefinedOr(maybeMatch.value[2]), () => "");
    const webCryptoAlgorithm = algorithmTag === "sha512" ? "SHA-512" : "SHA-256";

    const digestBuffer = yield* Effect.tryPromise({
      try: () => {
        const copy = new Uint8Array(bytes.byteLength);
        copy.set(bytes);
        return crypto.subtle.digest(webCryptoAlgorithm, copy);
      },
      catch: (cause) => `Tarball integrity digest failed: ${cause instanceof Error ? cause.message : String(cause)}`,
    });
    const actualBase64 = bytesToBase64(new Uint8Array(digestBuffer));
    if (!constantTimeEqual(actualBase64, expectedBase64)) {
      return yield* Effect.fail(`Tarball integrity mismatch for ${algorithmTag}`);
    }
  });
}

/** Reads a Fetch Response body stream up to `maxBytes`, aborting early if the payload exceeds the cap. */
export function readBoundedResponseBytes(response: Response, maxBytes: number): Effect.Effect<Uint8Array, string> {
  return Effect.tryPromise({
    try: async () => {
      const maybeBody = Option.fromNullOr(response.body);
      if (Option.isNone(maybeBody)) {
        return new Uint8Array(0);
      }
      const reader = maybeBody.value.getReader();
      const chunks: Array<Uint8Array> = [];
      let total = 0;
      try {
        for (;;) {
          const step = await reader.read();
          if (step.done) {
            break;
          }
          const rawChunk: unknown = step.value;
          if (!(rawChunk instanceof Uint8Array)) {
            continue;
          }
          total += rawChunk.byteLength;
          if (total > maxBytes) {
            await reader.cancel();
            throw new Error(`Response exceeded maximum size of ${maxBytes} bytes`);
          }
          chunks.push(rawChunk);
        }
      } finally {
        reader.releaseLock();
      }
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return combined;
    },
    catch: (cause) => (cause instanceof Error ? cause.message : String(cause)),
  });
}

/** Decompresses a gzip buffer via the standard Web `DecompressionStream` API with a strict output size cap. */
export function gunzipBounded(compressed: Uint8Array, maxDecompressedBytes: number = MAX_TARBALL_DECOMPRESSED_BYTES): Effect.Effect<Uint8Array, string> {
  return Effect.tryPromise({
    try: async () => {
      const copy = new Uint8Array(compressed.byteLength);
      copy.set(compressed);
      const stream = new Blob([copy]).stream().pipeThrough(new DecompressionStream("gzip"));
      const reader = stream.getReader();
      const chunks: Array<Uint8Array> = [];
      let total = 0;
      try {
        for (;;) {
          const step = await reader.read();
          if (step.done) {
            break;
          }
          const rawChunk: unknown = step.value;
          if (!(rawChunk instanceof Uint8Array)) {
            continue;
          }
          total += rawChunk.byteLength;
          if (total > maxDecompressedBytes) {
            await reader.cancel();
            throw new Error(`Decompressed tarball exceeded maximum size of ${maxDecompressedBytes} bytes`);
          }
          chunks.push(rawChunk);
        }
      } finally {
        reader.releaseLock();
      }
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return combined;
    },
    catch: (cause) => `Tarball gunzip failed: ${cause instanceof Error ? cause.message : String(cause)}`,
  });
}

function readTarString(header: Uint8Array, start: number, length: number): string {
  const slice = header.subarray(start, start + length);
  let end = slice.length;
  for (let index = 0; index < slice.length; index++) {
    const byte = Option.getOrElse(Option.fromUndefinedOr(slice[index]), () => 0);
    if (byte === 0) {
      end = index;
      break;
    }
  }
  return utf8Decoder.decode(slice.subarray(0, end));
}

function parseTarOctalSize(header: Uint8Array): Option.Option<number> {
  const raw = readTarString(header, 124, 12).trim();
  if (raw.length === 0) {
    return Option.some(0);
  }
  if (!/^[0-7]+$/.test(raw)) {
    return Option.none();
  }
  const size = Number.parseInt(raw, 8);
  return Number.isSafeInteger(size) && size >= 0 ? Option.some(size) : Option.none();
}

function isZeroBlock(bytes: Uint8Array, offset: number): boolean {
  for (let index = 0; index < TAR_BLOCK_SIZE; index++) {
    const byte = Option.getOrElse(Option.fromUndefinedOr(bytes[offset + index]), () => 0);
    if (byte !== 0) {
      return false;
    }
  }
  return true;
}

function parsePaxPath(payload: Uint8Array): Option.Option<string> {
  const text = utf8Decoder.decode(payload);
  let cursor = 0;
  while (cursor < text.length) {
    const spaceIndex = text.indexOf(" ", cursor);
    if (spaceIndex <= cursor) {
      break;
    }
    const recordLength = Number.parseInt(text.slice(cursor, spaceIndex), 10);
    if (!Number.isSafeInteger(recordLength) || recordLength <= 0 || cursor + recordLength > text.length) {
      break;
    }
    const record = text.slice(spaceIndex + 1, cursor + recordLength).replace(/\n$/, "");
    if (record.startsWith("path=")) {
      return Option.some(record.slice("path=".length));
    }
    cursor += recordLength;
  }
  return Option.none();
}

/**
 * Extracts a requested subset of files from a POSIX ustar / PAX / GNU-LongLink `.tar` archive.
 * Paths in `wantedPaths` must already be normalized (e.g. `"dist/worker/index.js"`, without `"package/"`).
 */
export function extractTarFiles(tarBytes: Uint8Array, wantedPaths: ReadonlySet<string>): Effect.Effect<ReadonlyMap<string, Uint8Array>, string> {
  return Effect.gen(function* () {
    const extracted = new Map<string, Uint8Array>();
    let offset = 0;
    let maybeNextOverridePath = Option.none<string>();

    while (offset + TAR_BLOCK_SIZE <= tarBytes.byteLength) {
      if (isZeroBlock(tarBytes, offset)) {
        break;
      }
      const header = tarBytes.subarray(offset, offset + TAR_BLOCK_SIZE);
      const maybeSize = parseTarOctalSize(header);
      if (Option.isNone(maybeSize)) {
        return yield* Effect.fail(`Malformed tar header size at offset ${offset}`);
      }
      const fileSize = maybeSize.value;
      const dataStart = offset + TAR_BLOCK_SIZE;
      const dataEnd = dataStart + fileSize;
      if (dataEnd > tarBytes.byteLength) {
        return yield* Effect.fail(`Truncated tar entry at offset ${offset}`);
      }

      const typeFlagByte = Option.getOrElse(Option.fromUndefinedOr(header[156]), () => 0);
      const typeFlag = typeFlagByte === 0 ? "0" : String.fromCharCode(typeFlagByte);

      if (typeFlag === "x") {
        maybeNextOverridePath = parsePaxPath(tarBytes.subarray(dataStart, dataEnd));
      } else if (typeFlag === "L") {
        const longName = utf8Decoder.decode(tarBytes.subarray(dataStart, dataEnd)).replace(/\0+$/, "");
        maybeNextOverridePath = longName.length > 0 ? Option.some(longName) : Option.none();
      } else if (typeFlag === "0") {
        const rawName = readTarString(header, 0, 100);
        const rawPrefix = readTarString(header, 345, 155);
        const headerPath = rawPrefix.length > 0 ? `${rawPrefix}/${rawName}` : rawName;
        const candidatePath = Option.getOrElse(maybeNextOverridePath, () => headerPath);
        maybeNextOverridePath = Option.none();

        const maybeNormalized = normalizeTarballPath(candidatePath);
        if (Option.isSome(maybeNormalized) && wantedPaths.has(maybeNormalized.value)) {
          const fileCopy = new Uint8Array(fileSize);
          fileCopy.set(tarBytes.subarray(dataStart, dataEnd));
          extracted.set(maybeNormalized.value, fileCopy);
        }
      } else {
        maybeNextOverridePath = Option.none();
      }

      const paddedSize = Math.ceil(fileSize / TAR_BLOCK_SIZE) * TAR_BLOCK_SIZE;
      offset = dataStart + paddedSize;
    }

    return extracted;
  });
}

/** Verifies optional integrity, gunzips a `.tgz` archive, and extracts every requested module path. */
export function extractModulesFromTgz(input: {
  readonly compressedBytes: Uint8Array;
  readonly maybeIntegrity: Option.Option<string>;
  readonly requestedPaths: ReadonlyArray<string>;
}): Effect.Effect<ReadonlyMap<string, Uint8Array>, string> {
  return Effect.gen(function* () {
    if (Option.isSome(input.maybeIntegrity)) {
      yield* verifySubresourceIntegrity(input.compressedBytes, input.maybeIntegrity.value);
    }
    const tarBytes = yield* gunzipBounded(input.compressedBytes, MAX_TARBALL_DECOMPRESSED_BYTES);
    const wanted = new Set(input.requestedPaths);
    const extracted = yield* extractTarFiles(tarBytes, wanted);
    for (const path of input.requestedPaths) {
      if (!extracted.has(path)) {
        return yield* Effect.fail(`Tarball is missing required worker module "${path}"`);
      }
    }
    return extracted;
  });
}
