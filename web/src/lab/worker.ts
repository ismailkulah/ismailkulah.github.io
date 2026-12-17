import { binary } from "./catalog";
import { demo } from "./demo";
import { decode, digest } from "./binary";
import { examine } from "./text";
self.onmessage = async ({ data }) => {
	try {
		const { id } = data;
		const files: File[] = data.sample ? demo(id) : data.files;
		if (
			!files.length ||
			files.length > 40 ||
			new Set(files.map((f) => f.name)).size !== files.length ||
			files.reduce((n, f) => n + f.size, 0) >
				(binary.includes(id) ? 33554432 : 5000000)
		)
			throw Error();
		const evidence = [],
			sources = [];
		let result:Awaited<ReturnType<typeof decode>>|undefined;
		for (const f of files) {
			const raw = await f.arrayBuffer();
			evidence.push({ name: f.name, bytes: f.size, sha256: await digest(raw) });
			if (
				!binary.includes(id) ||
				(id === "manifest" && f.name.endsWith(".sha256"))
			)
				sources.push({
					name: f.name,
					text: new TextDecoder("utf-8", { fatal: true }).decode(raw),
				});
			else if (id !== "manifest") {
				if (files.length !== 1) throw Error();
				result = await decode(id, raw);
			}
		}
		if (id === "manifest") {
			const expected = new Map<string, string>();
			for (const s of sources)
				for (const line of s.text.split(/\r?\n/)) {
					if (!line.trim()) continue;
					const m = line.match(/^([\da-f]{64})\s+[ *]?(.+)$/i);
					if (!m || expected.has(m[2])) throw Error();
					expected.set(m[2], m[1].toLowerCase());
				}
			const rows = evidence
				.filter((e) => !e.name.endsWith(".sha256"))
				.map((e) => {
					const hash = expected.get(e.name);
					expected.delete(e.name);
					return [
						e.name,
						e.bytes,
						e.sha256,
						!hash ? "UNVERIFIED" : hash === e.sha256 ? "MATCH" : "MISMATCH",
					];
				});
			for (const [name, hash] of expected)
				rows.push([name, "—", hash, "MISSING"]);
			result = {
				columns: ["File", "Bytes", "SHA-256", "Status"],
				rows,
				total: rows.length,
				skipped: [],
			};
		}
		self.postMessage({ ...(result ?? examine(id, sources)), evidence });
	} catch {
		self.postMessage(null);
	}
};
