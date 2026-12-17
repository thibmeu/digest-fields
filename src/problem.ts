import { serializeByteSequence } from "structured-headers";
import { type Bytes, toBufferSource } from "./bytes.ts";
import type { DigestError, DigestFieldHeader, DigestHeader } from "./index.ts";

export const PROBLEM_JSON_MEDIA_TYPE = "application/problem+json";
export const DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM =
	"https://iana.org/assignments/http-problem-types#digest-unsupported-algorithms";
export const DIGEST_INVALID_VALUES_PROBLEM =
	"https://iana.org/assignments/http-problem-types#digest-invalid-values";
export const DIGEST_MISMATCHED_VALUES_PROBLEM =
	"https://iana.org/assignments/http-problem-types#digest-mismatched-values";

export type DigestProblem =
	| {
			type: typeof DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM;
			title: "Unsupported Hashing Algorithms";
			status: 400;
			unsupported_algorithms?: { algorithm: string; header: DigestFieldHeader }[];
	  }
	| {
			type: typeof DIGEST_INVALID_VALUES_PROBLEM;
			title: "Invalid Digest Values";
			status: 400;
			invalid_digests?: { algorithm: string; header: DigestHeader; reason: string }[];
	  }
	| {
			type: typeof DIGEST_MISMATCHED_VALUES_PROBLEM;
			title: "Mismatched Digest Values";
			status: 400;
			mismatched_digests?: { algorithm: string; header: DigestHeader; provided_digest: string }[];
	  };

function formatProvidedDigest(value: string | Bytes): string {
	if (typeof value !== "string") return serializeByteSequence(toBufferSource(value));
	const b64 = value.slice(1, -1);
	if (
		value.length < 2 ||
		!value.startsWith(":") ||
		!value.endsWith(":") ||
		!/^[A-Za-z0-9+/=]*$/.test(b64)
	) {
		throw new TypeError("Expected a Structured Fields byte sequence");
	}
	try {
		atob(b64);
	} catch {
		throw new TypeError("Expected a Structured Fields byte sequence");
	}
	return value;
}

/** Build an RFC 9457 Problem Details object for unsupported digest algorithms. */
export function unsupportedAlgorithmsProblem(
	entries?: readonly { algorithm: string; header: DigestFieldHeader }[],
): Extract<DigestProblem, { type: typeof DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM }> {
	return {
		type: DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM,
		title: "Unsupported Hashing Algorithms",
		status: 400,
		...(entries?.length
			? {
					unsupported_algorithms: entries.map(({ algorithm, header }) => ({ algorithm, header })),
				}
			: {}),
	};
}

/** Build an RFC 9457 Problem Details object for structurally invalid digest values. */
export function invalidDigestsProblem(
	entries?: readonly { algorithm: string; header: DigestHeader; reason: string }[],
): Extract<DigestProblem, { type: typeof DIGEST_INVALID_VALUES_PROBLEM }> {
	return {
		type: DIGEST_INVALID_VALUES_PROBLEM,
		title: "Invalid Digest Values",
		status: 400,
		...(entries?.length
			? {
					invalid_digests: entries.map(({ algorithm, header, reason }) => ({
						algorithm,
						header,
						reason,
					})),
				}
			: {}),
	};
}

/** Build an RFC 9457 Problem Details object for mismatched digest values. */
export function mismatchedDigestsProblem(
	entries?: readonly { algorithm: string; header: DigestHeader; provided_digest: string | Bytes }[],
): Extract<DigestProblem, { type: typeof DIGEST_MISMATCHED_VALUES_PROBLEM }> {
	return {
		type: DIGEST_MISMATCHED_VALUES_PROBLEM,
		title: "Mismatched Digest Values",
		status: 400,
		...(entries?.length
			? {
					mismatched_digests: entries.map(({ algorithm, header, provided_digest }) => ({
						algorithm,
						header,
						provided_digest: formatProvidedDigest(provided_digest),
					})),
				}
			: {}),
	};
}

/**
 * Convert a DigestError to an RFC 9457 Problem Details object.
 * Returns undefined for "missing" and "malformed", which have no digest problem type.
 * Omit header to leave out the extension array.
 */
export function digestProblem(
	error: DigestError,
	header?: DigestHeader,
): DigestProblem | undefined {
	switch (error.code) {
		case "unsupported":
			return unsupportedAlgorithmsProblem(
				header === undefined
					? undefined
					: error.details.map(({ algorithm }) => ({ algorithm, header })),
			);
		case "invalid":
			return invalidDigestsProblem(
				header === undefined
					? undefined
					: error.details.flatMap(({ algorithm, reason }) =>
							reason ? [{ algorithm, header, reason }] : [],
						),
			);
		case "mismatch":
			return mismatchedDigestsProblem(
				header === undefined
					? undefined
					: error.details.flatMap(({ algorithm, provided }) =>
							provided ? [{ algorithm, header, provided_digest: provided }] : [],
						),
			);
		case "missing":
		case "malformed":
			return undefined;
	}
}
