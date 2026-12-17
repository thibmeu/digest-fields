import { expect, test } from "vitest";
import {
	CONTENT_DIGEST_HEADER,
	DIGEST_INVALID_VALUES_PROBLEM,
	DIGEST_MISMATCHED_VALUES_PROBLEM,
	DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM,
	DigestError,
	digestProblem,
	invalidDigestsProblem,
	mismatchedDigestsProblem,
	PROBLEM_JSON_MEDIA_TYPE,
	REPR_DIGEST_HEADER,
	UNENCODED_DIGEST_HEADER,
	unsupportedAlgorithmsProblem,
	verifyDigest,
	WANT_REPR_DIGEST_HEADER,
} from "../src/index.ts";

const text = new TextEncoder();

async function catchDigestError(promise: Promise<void>): Promise<DigestError> {
	try {
		await promise;
	} catch (err) {
		if (err instanceof DigestError) return err;
		throw err;
	}
	throw new Error("Expected DigestError");
}

test("draft-ietf-httpapi-digest-fields-problem-types §3.1 — unsupported algorithms", async () => {
	expect(PROBLEM_JSON_MEDIA_TYPE).toBe("application/problem+json");
	expect(
		unsupportedAlgorithmsProblem([
			{ algorithm: "md5", header: REPR_DIGEST_HEADER },
			{ algorithm: "md5", header: CONTENT_DIGEST_HEADER },
			{ algorithm: "md5", header: UNENCODED_DIGEST_HEADER },
		]),
	).toEqual({
		type: DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM,
		title: "Unsupported Hashing Algorithms",
		status: 400,
		unsupported_algorithms: [
			{ algorithm: "md5", header: "Repr-Digest" },
			{ algorithm: "md5", header: "Content-Digest" },
			{ algorithm: "md5", header: "Unencoded-Digest" },
		],
	});

	expect(
		unsupportedAlgorithmsProblem([{ algorithm: "md5", header: WANT_REPR_DIGEST_HEADER }]),
	).toEqual({
		type: DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM,
		title: "Unsupported Hashing Algorithms",
		status: 400,
		unsupported_algorithms: [{ algorithm: "md5", header: "Want-Repr-Digest" }],
	});

	const err = await catchDigestError(
		verifyDigest(
			text.encode('{"title": "New Title"}\n'),
			"md5=:Uwq9xB4MJtDTknVOSEE1WA==:, sha=:AQ==:",
		),
	);
	expect(digestProblem(err, REPR_DIGEST_HEADER)).toEqual({
		type: DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM,
		title: "Unsupported Hashing Algorithms",
		status: 400,
		unsupported_algorithms: [
			{ algorithm: "md5", header: "Repr-Digest" },
			{ algorithm: "sha", header: "Repr-Digest" },
		],
	});
	expect(digestProblem(err)).toEqual({
		type: DIGEST_UNSUPPORTED_ALGORITHMS_PROBLEM,
		title: "Unsupported Hashing Algorithms",
		status: 400,
	});
});

test("draft-ietf-httpapi-digest-fields-problem-types §3.2 — invalid digest values", async () => {
	// Figure 5/6: sha-512 truncated to 32 bytes
	const truncated = "sha-512=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";
	const err = await catchDigestError(verifyDigest(text.encode('{"hello": "world"}\n'), truncated));
	expect(err.code).toBe("invalid");
	expect(digestProblem(err, REPR_DIGEST_HEADER)).toEqual({
		type: DIGEST_INVALID_VALUES_PROBLEM,
		title: "Invalid Digest Values",
		status: 400,
		invalid_digests: [
			{
				algorithm: "sha-512",
				header: "Repr-Digest",
				reason: "digest value is not 64 bytes long",
			},
		],
	});

	// Collects all invalid supported algorithms in one field
	const bothInvalid = await catchDigestError(
		verifyDigest(text.encode("x"), "sha-256=:AQ==:, sha-512=:Ag==:"),
	);
	expect(digestProblem(bothInvalid, CONTENT_DIGEST_HEADER)).toEqual({
		type: DIGEST_INVALID_VALUES_PROBLEM,
		title: "Invalid Digest Values",
		status: 400,
		invalid_digests: [
			{
				algorithm: "sha-256",
				header: "Content-Digest",
				reason: "digest value is not 32 bytes long",
			},
			{
				algorithm: "sha-512",
				header: "Content-Digest",
				reason: "digest value is not 64 bytes long",
			},
		],
	});

	expect(invalidDigestsProblem()).toEqual({
		type: DIGEST_INVALID_VALUES_PROBLEM,
		title: "Invalid Digest Values",
		status: 400,
	});
});

test("draft-ietf-httpapi-digest-fields-problem-types §3.3 — mismatched digest values", async () => {
	// Figure 7/8: digest of '{"hello": "world"}\n' checked against '{"hello": "woXYZ"}\n'
	const field = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";
	const err = await catchDigestError(verifyDigest(text.encode('{"hello": "woXYZ"}\n'), field));
	expect(err.code).toBe("mismatch");
	expect(digestProblem(err, REPR_DIGEST_HEADER)).toEqual({
		type: DIGEST_MISMATCHED_VALUES_PROBLEM,
		title: "Mismatched Digest Values",
		status: 400,
		mismatched_digests: [
			{
				algorithm: "sha-256",
				provided_digest: ":RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
				header: "Repr-Digest",
			},
		],
	});

	expect(mismatchedDigestsProblem()).toEqual({
		type: DIGEST_MISMATCHED_VALUES_PROBLEM,
		title: "Mismatched Digest Values",
		status: 400,
	});
	expect(
		mismatchedDigestsProblem([
			{ algorithm: "sha-256", header: REPR_DIGEST_HEADER, provided_digest: Uint8Array.of(1, 2) },
		]),
	).toEqual({
		type: DIGEST_MISMATCHED_VALUES_PROBLEM,
		title: "Mismatched Digest Values",
		status: 400,
		mismatched_digests: [
			{ algorithm: "sha-256", header: "Repr-Digest", provided_digest: ":AQI=:" },
		],
	});
	expect(() =>
		mismatchedDigestsProblem([
			{ algorithm: "sha-256", header: REPR_DIGEST_HEADER, provided_digest: "not-a-byte-sequence" },
		]),
	).toThrow(TypeError);
	expect(() =>
		mismatchedDigestsProblem([
			{ algorithm: "sha-256", header: REPR_DIGEST_HEADER, provided_digest: ":!invalid!:" },
		]),
	).toThrow(TypeError);
	expect(digestProblem(err)).toEqual({
		type: DIGEST_MISMATCHED_VALUES_PROBLEM,
		title: "Mismatched Digest Values",
		status: 400,
	});
});

test("missing, malformed and defensive DigestError edge cases", async () => {
	const missing = await catchDigestError(verifyDigest(text.encode("x"), null));
	const missingRequired = await catchDigestError(
		verifyDigest(
			text.encode('{"hello": "world"}\n'),
			"sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
			"sha-512",
		),
	);
	const malformed = await catchDigestError(verifyDigest(text.encode("x"), "sha-256=1"));

	expect(digestProblem(missing, CONTENT_DIGEST_HEADER)).toBeUndefined();
	expect(digestProblem(missingRequired, CONTENT_DIGEST_HEADER)).toBeUndefined();
	expect(digestProblem(malformed, CONTENT_DIGEST_HEADER)).toBeUndefined();
	expect(digestProblem(new DigestError("mismatch", "manual"), CONTENT_DIGEST_HEADER)).toEqual({
		type: DIGEST_MISMATCHED_VALUES_PROBLEM,
		title: "Mismatched Digest Values",
		status: 400,
	});
	// Manual invalid errors without a structured detail reason must not leak error.message.
	expect(
		digestProblem(
			new DigestError("invalid", "internal secret", { details: [{ algorithm: "sha-256" }] }),
			CONTENT_DIGEST_HEADER,
		),
	).toEqual({
		type: DIGEST_INVALID_VALUES_PROBLEM,
		title: "Invalid Digest Values",
		status: 400,
	});
	// Provided digest bytes are defensively copied at DigestError construction.
	const provided = Uint8Array.of(1, 2, 3);
	const manualMismatch = new DigestError("mismatch", "mismatch", {
		details: [{ algorithm: "sha-256", provided }],
	});
	provided.fill(0);
	expect(digestProblem(manualMismatch, CONTENT_DIGEST_HEADER)).toEqual({
		type: DIGEST_MISMATCHED_VALUES_PROBLEM,
		title: "Mismatched Digest Values",
		status: 400,
		mismatched_digests: [
			{ algorithm: "sha-256", header: "Content-Digest", provided_digest: ":AQID:" },
		],
	});
});
