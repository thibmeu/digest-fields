export type Bytes = ArrayBuffer | ArrayBufferView;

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
