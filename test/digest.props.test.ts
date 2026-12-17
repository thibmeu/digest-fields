import { fc, test } from "@fast-check/vitest";
import { expect } from "vitest";
import {
	digest,
	parseDigest,
	parseWantDigest,
	serializeDigest,
	serializeWantDigest,
	verifyDigest,
} from "../src/index.ts";

const algorithms = fc.shuffledSubarray(["sha-256", "sha-512"] as const, { minLength: 1 });
const key = fc.stringMatching(/^[a-z*][a-z0-9_.*-]{0,15}$/);

test.prop([fc.uint8Array(), algorithms])(
	"digests verify only the original bytes",
	async (body, names) => {
		const field = await digest(body, names);
		expect(Object.keys(parseDigest(field))).toEqual(names);
		expect(await verifyDigest(body, field)).toBe(true);
		const extended = new Uint8Array(body.length + 1);
		extended.set(body);
		expect(await verifyDigest(extended, field)).toBe(false);
	},
);

test.prop([fc.uint8Array({ minLength: 2 }), algorithms])(
	"hashing ignores bytes outside the view",
	async (bytes, names) => {
		const view = bytes.subarray(1, -1);
		expect(await digest(view, names)).toBe(await digest(view.slice(), names));
	},
);

test.prop([fc.dictionary(key, fc.uint8Array())])("digest dictionaries round-trip", (values) => {
	expect(parseDigest(serializeDigest(values))).toEqual(values);
});

test.prop([fc.dictionary(key, fc.integer({ min: 0, max: 10 }))])(
	"preference dictionaries round-trip",
	(values) => {
		expect(parseWantDigest(serializeWantDigest(values))).toEqual(values);
	},
);
