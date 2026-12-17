import { parseDictionary, serializeDictionary } from "structured-headers";

export const CONTENT_DIGEST_HEADER = "Content-Digest";
export const REPR_DIGEST_HEADER = "Repr-Digest";
export const UNENCODED_DIGEST_HEADER = "Unencoded-Digest";
export const WANT_CONTENT_DIGEST_HEADER = "Want-Content-Digest";
export const WANT_REPR_DIGEST_HEADER = "Want-Repr-Digest";
export const WANT_UNENCODED_DIGEST_HEADER = "Want-Unencoded-Digest";

export type Algorithm = "sha-256" | "sha-512";
export type Bytes = ArrayBuffer | ArrayBufferView;
export type Digests = Partial<Record<string, Uint8Array<ArrayBuffer>>>;
export type Preferences = Partial<Record<string, number>>;
export type DigestErrorCode = "missing" | "malformed" | "unsupported" | "mismatch";

/** Why verifyDigest rejected a field. */
export class DigestError extends Error {
	override readonly name = "DigestError";
	readonly code: DigestErrorCode;

	constructor(code: DigestErrorCode, message: string, options?: ErrorOptions) {
		super(message, options);
		this.code = code;
	}
}

function supported(name: string): name is Algorithm {
	return name === "sha-256" || name === "sha-512";
}

function isResizable(buffer: ArrayBuffer): boolean {
	return Reflect.get(ArrayBuffer.prototype, "resizable", buffer) === true;
}

function toBufferSource(data: Bytes): ArrayBuffer | Uint8Array<ArrayBuffer> {
	if (data instanceof ArrayBuffer) {
		return isResizable(data) ? new Uint8Array(data).slice() : data;
	}
	if (!ArrayBuffer.isView(data)) {
		// Check the native ArrayBuffer brand across realms before constructing a local view.
		Reflect.get(ArrayBuffer.prototype, "byteLength", data);
		const view = new Uint8Array(data);
		return isResizable(data) ? view.slice() : view;
	}
	if (data.buffer instanceof ArrayBuffer && !isResizable(data.buffer)) {
		return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
	}
	const copy = new Uint8Array(data.byteLength);
	copy.set(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
	return copy;
}

/** Parse Content-Digest, Repr-Digest or Unencoded-Digest, ignoring parameters. */
export function parseDigest(field: string): Digests {
	const result: Digests = Object.create(null);
	for (const [name, [value]] of parseDictionary(field)) {
		if (!(value instanceof ArrayBuffer)) throw new TypeError("Expected a digest byte sequence");
		result[name] = new Uint8Array(value);
	}
	return result;
}

/** Format precomputed digests, including those from incremental hashers. */
export function serializeDigest(digests: Readonly<Partial<Record<string, Bytes>>>): string {
	if (digests instanceof Map || Array.isArray(digests)) {
		throw new TypeError("Expected a digest record");
	}
	const entries: Record<string, ArrayBuffer | Uint8Array<ArrayBuffer>> = Object.create(null);
	for (const [name, value] of Object.entries(digests)) {
		if (value === undefined) continue;
		entries[name] = toBufferSource(value);
	}
	return serializeDictionary(entries);
}

function hash(data: Bytes, names: Algorithm[]) {
	const bytes = toBufferSource(data);
	// Start every hash before yielding so callers cannot change the input between hashes.
	return Promise.all(
		names.map(async (name) => [name, await crypto.subtle.digest(name, bytes)] as const),
	);
}

/** Hash the supplied bytes with one or more algorithms. Defaults to SHA-256. */
export async function digest(
	data: Bytes,
	algorithms: Algorithm | readonly Algorithm[] = "sha-256",
): Promise<string> {
	const names = typeof algorithms === "string" ? [algorithms] : [...new Set(algorithms)];
	if (!names.length || !names.every(supported)) throw new TypeError("Expected SHA-256 or SHA-512");
	return serializeDictionary(Object.fromEntries(await hash(data, names)));
}

function mismatch(name: Algorithm): DigestError {
	return new DigestError("mismatch", `${name} digest does not match the bytes`);
}

/**
 * Require at least one supported digest and verify every supported member.
 * Throws a DigestError if the field fails verification. Web Crypto errors propagate.
 */
export async function verifyDigest(
	data: Bytes,
	field: string | null | undefined,
	required?: Algorithm,
): Promise<void> {
	if (required !== undefined && !supported(required)) {
		throw new TypeError("Expected SHA-256 or SHA-512");
	}
	let digests: Digests;
	try {
		digests = parseDigest(field ?? "");
	} catch (cause) {
		throw new DigestError("malformed", "Malformed digest field", { cause });
	}
	if (!Object.keys(digests).length) throw new DigestError("missing", "Missing digest field");
	const names = Object.keys(digests).filter(supported);
	if (required !== undefined && !names.includes(required)) {
		throw new DigestError("missing", `Missing required ${required} digest`);
	}
	if (!names.length) throw new DigestError("unsupported", "No sha-256 or sha-512 digest");
	for (const name of names) {
		if (digests[name]?.length !== (name === "sha-256" ? 32 : 64)) throw mismatch(name);
	}

	for (const [name, buffer] of await hash(data, names)) {
		const expected = digests[name];
		const actual = new Uint8Array(buffer);
		if (actual.length !== expected?.length) throw mismatch(name);
		let difference = 0;
		for (let i = 0; i < expected.length; i++) {
			difference |= (actual[i] ?? 0) ^ (expected[i] ?? 0);
		}
		if (difference !== 0) throw mismatch(name);
	}
}

function weight(value: unknown): number {
	if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 10) {
		throw new TypeError("Expected an integer preference from 0 to 10");
	}
	return value === 0 ? 0 : value;
}

/** Parse any of the three Want-*-Digest fields. */
export function parseWantDigest(field: string): Preferences {
	const result: Preferences = Object.create(null);
	for (const [name, [value]] of parseDictionary(field)) result[name] = weight(value);
	// The parser maps both 1 and 1.0 to 1. Check whether any winning member value was a decimal.
	if (field.includes(".")) {
		const decimal = new Map<string, boolean>();
		const unquoted = field.replace(/%"[^"]*"|"(?:[^"\\]|\\.)*"/g, "");
		for (const member of unquoted.split(",")) {
			const match = /^[ \t]*([a-z*][a-z0-9_.*-]*)(=[^;]*)?/.exec(member);
			if (match?.[1]) decimal.set(match[1], match[2]?.includes(".") ?? false);
		}
		for (const isDecimal of decimal.values()) {
			if (isDecimal) throw new TypeError("Digest preferences must be integers");
		}
	}
	return result;
}

export function serializeWantDigest(preferences: Readonly<Preferences>): string {
	if (preferences instanceof Map || Array.isArray(preferences)) {
		throw new TypeError("Expected a preference record");
	}
	const entries: Record<string, number> = Object.create(null);
	for (const [name, value] of Object.entries(preferences)) {
		if (value === undefined) continue;
		entries[name] = weight(value);
	}
	return serializeDictionary(entries);
}

/** Prefer SHA-512 on ties. Zero and unlisted algorithms are ineligible. */
export function selectAlgorithm(preferences: Readonly<Preferences>): Algorithm | undefined {
	const sha256 = weight(Object.hasOwn(preferences, "sha-256") ? (preferences["sha-256"] ?? 0) : 0);
	const sha512 = weight(Object.hasOwn(preferences, "sha-512") ? (preferences["sha-512"] ?? 0) : 0);
	if (sha256 > sha512) return "sha-256";
	if (sha512 > 0) return "sha-512";
}
