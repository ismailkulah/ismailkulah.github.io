import { decode } from "./dfir";
self.onmessage = async ({ data: files }: { data: File[] }) => {
	let total = 0;
	for (const [i, f] of files.entries()) {
		const buffer = await f.arrayBuffer();
		const hash = Array.from(
			new Uint8Array(await crypto.subtle.digest("SHA-256", buffer)),
			(b) => b.toString(16).padStart(2, "0"),
		).join("");
		const info = { name: f.name, size: f.size, hash, i };
		try {
			const result = decode(f.name, buffer);
			if (total + result.rows.length > 30000) throw Error("30 000 limit");
			total += result.rows.length;
			self.postMessage({ ...info, ...result });
		} catch (e) {
			self.postMessage({ ...info, error: String(e).slice(0, 140), rows: [] });
		}
	}
	self.postMessage({ done: true });
};
