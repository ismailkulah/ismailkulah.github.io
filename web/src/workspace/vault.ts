const enc = new TextEncoder();
async function key(password: string, salt: Uint8Array<ArrayBuffer>) {
	if (password.length < 14) throw Error();
	const base = await crypto.subtle.importKey(
		"raw",
		enc.encode(password),
		"PBKDF2",
		false,
		["deriveKey"],
	);
	return crypto.subtle.deriveKey(
		{ name: "PBKDF2", salt, iterations: 600000, hash: "SHA-256" },
		base,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}
export async function lock(password: string, text: string) {
	const salt = crypto.getRandomValues(new Uint8Array(16)),
		iv = crypto.getRandomValues(new Uint8Array(12));
	const cipher = await crypto.subtle.encrypt(
		{ name: "AES-GCM", iv },
		await key(password, salt),
		enc.encode(text),
	);
	return new Blob(["IKV1", salt, iv, cipher]);
}
export async function unlock(password: string, b: ArrayBuffer) {
	const dec = new TextDecoder();
	if (dec.decode(b.slice(0, 4)) !== "IKV1") throw Error();
	return dec.decode(
		await crypto.subtle.decrypt(
			{ name: "AES-GCM", iv: b.slice(20, 32) },
			await key(password, new Uint8Array(b.slice(4, 20))),
			b.slice(32),
		),
	);
}
