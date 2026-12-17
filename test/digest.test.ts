import { expect, test, vi } from "vitest";
import {
	DigestError,
	digest,
	parseDigest,
	parseWantDigest,
	selectAlgorithm,
	serializeDigest,
	serializeWantDigest,
	verifyDigest,
} from "../src/index.ts";

const text = new TextEncoder();
const plain = text.encode("An unexceptional string\n");
const sha256 = "sha-256=:5Bv3NIx05BPnh0jMph6v1RJ5Q7kl9LKMtQxmvc9+Z7Y=:";
const sha512 =
	"sha-512=:WjyMuMD9EI/v0RoJchcevbo6lF498VyE9564OgXf+98iJptoSvb1Czo9uVJu2bVU/tOv90huiMG3+YaMX1kipw==:";

test("RFC 9530 B.2 — HEAD has empty content but a complete selected representation", async () => {
	expect(await digest(new Uint8Array())).toBe(
		"sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
	);
	expect(await digest(text.encode('{"hello": "world"}\n'))).toBe(
		"sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:",
	);
});

test("Unencoded-Digest §6 — gzip range, coded representation and decoded representation", async () => {
	const hex =
		"1f8b0800791f086400ff73cc5328cd4bad484e2d28c9cccf4bcc51282e29cacc4be702007eaf074418000000";
	const gzip = Uint8Array.from(hex.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
	expect(await digest(gzip.subarray(0, 10))).toBe(
		"sha-256=:SotB7Pa5A7iHSBdh9mg1Ev/ktAzrxU4Z8ldcCIUyfI4=:",
	);
	expect(await digest(gzip)).toBe("sha-256=:kwcdt3RBGcsLaj7QSz9AW8MuwJaLjOJqUU/jKixF2oU=:");
	expect(await digest(plain, ["sha-256", "sha-512"])).toBe(`${sha256}, ${sha512}`);
	expect(await digest(plain, ["sha-256", "sha-256"])).toBe(sha256);
	await expect(digest(plain, [])).rejects.toThrow(TypeError);
	await expect(digest(plain, ["md5" as "sha-256"])).rejects.toThrow(TypeError);
});

test("verification requires a supported match and rejects conflicting digests", async () => {
	await verifyDigest(plain, `${sha256};v=1, future=:AQ==:, ${sha512}`);
	await verifyDigest(plain, `${sha256}, ${sha512}`, "sha-512");
	await expect(verifyDigest(plain, sha256, "sha-512")).rejects.toMatchObject({
		name: "DigestError",
		code: "missing",
	});
	await expect(verifyDigest(plain, "md5=:AQ==:", "sha-512")).rejects.toMatchObject({
		code: "missing",
	});
	await expect(verifyDigest(plain, sha256, "md5" as "sha-256")).rejects.toThrow(TypeError);
	await expect(verifyDigest(plain.subarray(0, -1), sha512)).rejects.toMatchObject({
		code: "mismatch",
	});
	await expect(
		verifyDigest(plain, `${sha256}, ${sha512.replace("Wjy", "Xjy")}`),
	).rejects.toMatchObject({ code: "mismatch" });
	const flippedLastByte = parseDigest(sha256)["sha-256"]?.slice();
	if (!flippedLastByte) throw new Error("Missing parsed sha-256");
	flippedLastByte[31] = (flippedLastByte[31] ?? 0) ^ 1;
	await expect(
		verifyDigest(plain, serializeDigest({ "sha-256": flippedLastByte })),
	).rejects.toMatchObject({ code: "mismatch" });
	for (const [field, code] of [
		[null, "missing"],
		[undefined, "missing"],
		["", "missing"],
		["   ", "missing"],
		["md5=:AQ==:", "unsupported"],
		["sha-256=:AQ==:", "invalid"],
		[`${sha256}, bad=1`, "malformed"],
		[`${sha256}, x=:!:`, "malformed"],
	] as const) {
		const error = await verifyDigest(plain, field).catch((err: unknown) => err);
		expect(error).toBeInstanceOf(DigestError);
		expect(error).toMatchObject({ name: "DigestError", code });
		if (code === "malformed") expect((error as DigestError).cause).toBeInstanceOf(Error);
	}
});

test("both hashes verify the bytes supplied at call time", async () => {
	const body = plain.slice();
	const mixed = `${sha256}, ${await digest(new Uint8Array(body.length), "sha-512")}`;
	const pending = verifyDigest(body, mixed);
	body.fill(0);
	await expect(pending).rejects.toMatchObject({ code: "mismatch" });
});

test("verification rejects wrong-length digests before hashing", async () => {
	const spy = vi.spyOn(crypto.subtle, "digest");
	try {
		await expect(verifyDigest(plain, `sha-256=:AQ==:, ${sha512}`)).rejects.toMatchObject({
			code: "invalid",
		});
		expect(spy).not.toHaveBeenCalled();
	} finally {
		spy.mockRestore();
	}
});

test("precomputed bytes respect view boundaries, input validation and Structured Fields key syntax", async () => {
	const bytes = Uint8Array.of(0, 255, 0).subarray(1, 2);
	const view = new DataView(Uint8Array.of(0, 0x41, 0x42, 0).buffer, 1, 2);
	expect(serializeDigest({ future: bytes })).toBe("future=:/w==:");
	expect(serializeDigest({ future: bytes.slice().buffer, skip: undefined })).toBe("future=:/w==:");
	expect(serializeDigest({ "a.b": view, constructor: bytes })).toBe(
		"a.b=:QUI=:, constructor=:/w==:",
	);
	expect(await digest(view)).toBe(await digest(Uint8Array.of(0x41, 0x42)));
	expect(parseDigest("future=:/w==:;ext")).toEqual({ future: bytes });
	expect(Object.getPrototypeOf(parseDigest("constructor=:/w==:"))).toBeNull();
	expect(() => serializeDigest({ "x, y": bytes })).toThrow();
	expect(() => serializeDigest({ "sha-256": "not-bytes" as unknown as Uint8Array })).toThrow(
		TypeError,
	);
	expect(() =>
		serializeDigest(new Map([["sha-256", "not-bytes"]]) as unknown as Record<string, Uint8Array>),
	).toThrow(TypeError);
});

type ResizableArrayBufferConstructor = new (
	byteLength: number,
	options: { maxByteLength: number },
) => ArrayBuffer;

test.runIf(typeof document !== "undefined")("accepts buffers from another realm", async () => {
	const frame = document.body.appendChild(document.createElement("iframe"));
	try {
		const realm = frame.contentDocument?.defaultView;
		if (!realm) throw new Error("Missing iframe window");
		const view = new realm.Uint8Array(plain);
		const buffer = view.buffer;
		expect(await digest(buffer)).toBe(sha256);
		expect(await digest(view)).toBe(sha256);
		expect(serializeDigest({ future: buffer.slice(0, 1) })).toBe("future=:QQ==:");
		if ("resizable" in ArrayBuffer.prototype) {
			const ResizableArrayBuffer = realm.ArrayBuffer as unknown as ResizableArrayBufferConstructor;
			const resizable = new ResizableArrayBuffer(plain.length, {
				maxByteLength: plain.length + 8,
			});
			new Uint8Array(resizable).set(plain);
			expect(await digest(resizable)).toBe(sha256);
		}
	} finally {
		frame.remove();
	}
});

test("SharedArrayBuffer-backed views work across digest, verifyDigest and serializeDigest", async () => {
	if (typeof SharedArrayBuffer === "undefined") return;
	const shared = new Uint8Array(new SharedArrayBuffer(plain.length + 2));
	shared.set(plain, 1);
	const slice = shared.subarray(1, 1 + plain.length);
	const field = await digest(slice);
	expect(field).toBe(sha256);
	await verifyDigest(slice, field);
	expect(serializeDigest({ future: shared.subarray(1, 2) })).toBe("future=:QQ==:");
});

test("resizable ArrayBuffers and views work across digest, verifyDigest and serializeDigest", async () => {
	if (!("resizable" in ArrayBuffer.prototype)) return;
	const ResizableArrayBuffer = ArrayBuffer as unknown as ResizableArrayBufferConstructor;
	const resizable = new ResizableArrayBuffer(plain.length + 2, {
		maxByteLength: plain.length + 16,
	});
	const bytes = new Uint8Array(resizable);
	bytes.set(plain, 1);
	const slice = new DataView(resizable, 1, plain.length);
	expect(await digest(slice)).toBe(sha256);
	await verifyDigest(slice, sha256);
	expect(serializeDigest({ future: new Uint8Array(resizable, 1, 1) })).toBe("future=:QQ==:");

	const exact = new ResizableArrayBuffer(plain.length, { maxByteLength: plain.length + 16 });
	new Uint8Array(exact).set(plain);
	expect(await digest(exact)).toBe(sha256);
	await verifyDigest(exact, sha256);

	// Shrinking below a view's bounds makes it out-of-bounds; it must throw, not hash as empty.
	const shrunk = new ResizableArrayBuffer(8, { maxByteLength: 16 });
	const oobTyped = new Uint8Array(shrunk, 4, 4);
	const oobDataView = new DataView(shrunk, 4, 4);
	(shrunk as ArrayBuffer & { resize: (n: number) => void }).resize(2);
	const emptySha256 = await digest(new Uint8Array());
	await expect(digest(oobTyped)).rejects.toThrow(TypeError);
	await expect(verifyDigest(oobTyped, emptySha256)).rejects.toThrow(TypeError);
	expect(() => serializeDigest({ "sha-256": oobTyped })).toThrow(TypeError);
	await expect(digest(oobDataView)).rejects.toThrow(TypeError);
});

test("detached ArrayBuffers and views are rejected rather than hashed as empty", async () => {
	if (!("transfer" in ArrayBuffer.prototype)) return;
	const emptySha256 = await digest(new Uint8Array());
	const detach = (buffer: ArrayBuffer) =>
		(buffer as ArrayBuffer & { transfer: () => ArrayBuffer }).transfer();

	const detachedBuffer = new ArrayBuffer(4);
	detach(detachedBuffer);
	await expect(digest(detachedBuffer)).rejects.toThrow(TypeError);
	await expect(verifyDigest(detachedBuffer, emptySha256)).rejects.toThrow(TypeError);
	expect(() => serializeDigest({ "sha-256": detachedBuffer })).toThrow(TypeError);

	const detachedTyped = new Uint8Array(new ArrayBuffer(4));
	detach(detachedTyped.buffer);
	await expect(digest(detachedTyped)).rejects.toThrow(TypeError);
	expect(() => serializeDigest({ "sha-256": detachedTyped })).toThrow(TypeError);

	const detachedDataView = new DataView(new ArrayBuffer(4));
	detach(detachedDataView.buffer);
	await expect(digest(detachedDataView)).rejects.toThrow(TypeError);
});

test("RFC 9530 §4 — negotiate only supported algorithms with positive weights", () => {
	const field = "sha-512=3, sha-256=10, unixsum=0";
	const preferences = parseWantDigest(`${field};q=1.0;note=", x=2.0"`);
	expect(serializeWantDigest(preferences)).toBe(field);
	expect(selectAlgorithm(preferences)).toBe("sha-256");
	expect(selectAlgorithm({ "sha-256": 1, "sha-512": 1 })).toBe("sha-512");
	expect(selectAlgorithm({ "sha-256": 0, future: 10 })).toBeUndefined();
	expect(selectAlgorithm(Object.create({ "sha-256": 10 }))).toBeUndefined();
	expect(parseWantDigest("a.b=5, constructor=3")).toEqual({ "a.b": 5, constructor: 3 });
	expect(serializeWantDigest({ "sha-256": 5, "sha-512": undefined })).toBe("sha-256=5");
});

test("preferences require Structured Fields integers in [0, 10]", () => {
	for (const value of ["-1", "11", "1.0", "0.0", "-0.0", "?1", "(1)"]) {
		expect(() => parseWantDigest(`sha-256=5, sha-512=${value}`)).toThrow();
	}
	expect(parseWantDigest("sha-256=1.0, sha-256=5")).toEqual({ "sha-256": 5 });
	expect(parseWantDigest('sha-256=5;note=%"hello\\\\, x=1.0"')).toEqual({ "sha-256": 5 });
	expect(() => parseWantDigest('sha-256=5;note=%"hello\\\\", sha-512=1.0')).toThrow(TypeError);
	expect(Object.is(parseWantDigest("sha-256=-0")["sha-256"], 0)).toBe(true);
	expect(() => serializeWantDigest({ "sha-256": 0.5 })).toThrow();
	expect(() => serializeWantDigest({ BAD: 5 })).toThrow(TypeError);
	expect(() =>
		serializeWantDigest(new Map([["sha-256", 99]]) as unknown as Record<string, number>),
	).toThrow(TypeError);
});

test("base64 encoding falls back cleanly when Uint8Array.prototype.toBase64 is unavailable", async () => {
	const descriptor = Object.getOwnPropertyDescriptor(Uint8Array.prototype, "toBase64");
	if (!descriptor?.configurable) return;
	Object.defineProperty(Uint8Array.prototype, "toBase64", {
		value: undefined,
		configurable: true,
		writable: true,
	});
	try {
		expect(await digest(plain)).toBe(sha256);
		expect(serializeDigest({ future: Uint8Array.of(0x41, 0x42) })).toBe("future=:QUI=:");
	} finally {
		Object.defineProperty(Uint8Array.prototype, "toBase64", descriptor);
	}
});
