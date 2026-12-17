export type Bytes = ArrayBuffer | ArrayBufferView;

type Base64Uint8Array = Uint8Array & { toBase64?: () => string };
type Base64Uint8ArrayConstructor = Uint8ArrayConstructor & {
	fromBase64?: (input: string) => Uint8Array;
};

function isArrayBuffer(buffer: ArrayBufferLike): buffer is ArrayBuffer {
	if (buffer instanceof ArrayBuffer) return true;
	try {
		Reflect.get(ArrayBuffer.prototype, "byteLength", buffer);
		return true;
	} catch {
		return false;
	}
}

function isResizable(buffer: ArrayBuffer): boolean {
	return Reflect.get(ArrayBuffer.prototype, "resizable", buffer) === true;
}

export function toBufferSource(data: Bytes): ArrayBuffer | Uint8Array<ArrayBuffer> {
	if (!ArrayBuffer.isView(data)) {
		Reflect.get(ArrayBuffer.prototype, "byteLength", data);
		if (Reflect.get(ArrayBuffer.prototype, "detached", data) === true) {
			throw new TypeError("Cannot use a detached ArrayBuffer");
		}
		if (isResizable(data)) return new Uint8Array(data).slice();
		return data instanceof ArrayBuffer ? data : new Uint8Array(data);
	}
	// Reject detached or out-of-bounds views (ES2024 reports byteLength 0 for shrunk TypedArrays).
	const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype) as {
		at: (this: ArrayBufferView, index: number) => unknown;
	};
	if (Reflect.get(typedArrayProto, Symbol.toStringTag, data) !== undefined) {
		Reflect.apply(typedArrayProto.at, data, [0]);
	} else {
		Reflect.get(DataView.prototype, "byteLength", data);
	}
	if (isArrayBuffer(data.buffer) && !isResizable(data.buffer)) {
		return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
	}
	const copy = new Uint8Array(data.byteLength);
	copy.set(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
	return copy;
}

export function toBase64(data: ArrayBuffer | Uint8Array<ArrayBuffer>): string {
	const bytes = (data instanceof Uint8Array ? data : new Uint8Array(data)) as Base64Uint8Array;
	if (typeof bytes.toBase64 === "function") return bytes.toBase64();
	let binary = "";
	for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i] ?? 0);
	return btoa(binary);
}

export function isValidBase64(value: string): boolean {
	if (!/^[A-Za-z0-9+/=]*$/.test(value)) return false;
	const { fromBase64 } = Uint8Array as Base64Uint8ArrayConstructor;
	try {
		if (typeof fromBase64 === "function") {
			fromBase64(value);
		} else {
			atob(value);
		}
		return true;
	} catch {
		return false;
	}
}
