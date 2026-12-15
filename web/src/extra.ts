export const extra = [
	[
		"hex",
		"0x",
		"Hex çevirici",
		"Hex converter",
		"UTF-8 metin ve onaltılık baytlar",
		"UTF-8 text and hex bytes",
	],
	[
		"url",
		"%",
		"URL kodlama",
		"URL encoding",
		"Sorgu bileşeni kodla veya çöz",
		"Encode or decode a query component",
	],
	[
		"defang",
		"[.]",
		"Bağlantı etkisizleştirme",
		"Defang links",
		"HTTP bağlantılarını rapora hazırla",
		"Prepare HTTP links for reports",
	],
	[
		"digest",
		"SHA",
		"Metin özeti",
		"Text digest",
		"SHA-256, SHA-384 ve SHA-512",
		"SHA-256, SHA-384 and SHA-512",
	],
	[
		"privacy",
		"URL",
		"Bağlantı temizleme",
		"Link cleaner",
		"Takip parametrelerini kaldır",
		"Remove tracking parameters",
	],
	[
		"unicode",
		"U+",
		"Görünmez karakterler",
		"Invisible characters",
		"Gizli biçim ve yön karakterlerini bul",
		"Locate formatting and direction marks",
	],
	[
		"frequency",
		"Σ",
		"Günlük özeti",
		"Log summary",
		"En sık tekrarlanan 100 satır",
		"Top 100 repeated lines",
	],
	[
		"redact",
		"•••",
		"Kayıt maskeleme",
		"Log redaction",
		"E-posta ve IPv4 kalıpları · Sonucu kontrol et",
		"Email and IPv4 patterns · Review output",
	],
	[
		"signature",
		"BIN",
		"Dosya imzası",
		"File signature",
		"İlk baytlardan olası türü bul",
		"Estimate type from leading bytes",
	],
	[
		"uuid",
		"v4",
		"UUID üretici",
		"UUID generator",
		"Rastgele 10 benzersiz kimlik",
		"Generate 10 random identifiers",
	],
] as const;
const bytes = (arr: Uint8Array) =>
	Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
export async function processInput(
	id: string,
	s: string,
	reverse: boolean,
	tr: boolean,
) {
	if (id === "uuid")
		return Array.from({ length: 10 }, () => crypto.randomUUID()).join("\n");
	if (!s || s.length > 100000) throw Error();
	switch (id) {
		case "hex": {
			if (!reverse) return bytes(new TextEncoder().encode(s));
			const h = s.replace(/\s/g, "");
			if (!/^[a-f\d]+$/i.test(h) || h.length % 2) throw Error();
			return new TextDecoder("utf-8", { fatal: true }).decode(
				Uint8Array.from(h.match(/../g)!, (v) => parseInt(v, 16)),
			);
		}
		case "url":
			return reverse ? decodeURIComponent(s) : encodeURIComponent(s);
		case "defang":
			return s
				.replace(/https?:\/\//gi, (m) =>
					m.toLowerCase().replace("http", "hxxp"),
				)
				.replaceAll(".", "[.]");
		case "digest":
			return (
				await Promise.all(
					["SHA-256", "SHA-384", "SHA-512"].map(
						async (name) =>
							name +
							" " +
							bytes(
								new Uint8Array(
									await crypto.subtle.digest(name, new TextEncoder().encode(s)),
								),
							),
					),
				)
			).join("\n");
		case "privacy": {
			const u = new URL(s);
			if (!["https:", "http:"].includes(u.protocol) || u.username || u.password)
				throw Error();
			for (const k of [...u.searchParams.keys()])
				if (/^(utm_.*|fbclid|gclid|msclkid)$/i.test(k))
					u.searchParams.delete(k);
			return u.href;
		}
		case "unicode":
			return (
				Array.from(
					s.matchAll(/[\p{Cf}\u00a0\u2028\u2029]/gu),
					(m) =>
						"UTF-16 #" +
						m.index +
						" · U+" +
						m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0"),
				).join("\n") || (tr ? "Bulunamadı" : "None found")
			);
		case "frequency": {
			const counts = new Map<string, number>();
			for (const line of s.split(/\r?\n/))
				if (line) counts.set(line, (counts.get(line) || 0) + 1);
			return [...counts]
				.sort((a, b) => b[1] - a[1])
				.slice(0, 100)
				.map(([line, n]) => n + " × " + line)
				.join("\n");
		}
		case "redact":
			return s
				.replace(/[\w.+-]{1,128}@[\w.-]+\.[a-z]{2,}/gi, "[EMAIL]")
				.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[IP]");
		default:
			throw Error();
	}
}
export async function signature(f: File, tr: boolean) {
	const h = bytes(new Uint8Array(await f.slice(0, 16).arrayBuffer()));
	if (!h) throw Error();
	const types = {
		"89504e470d0a1a0a": "PNG",
		ffd8ff: "JPEG",
		"255044462d": "PDF",
		"504b0304": "ZIP / Office",
		"47494638": "GIF",
		"1f8b": "GZIP",
		"377abcaf271c": "7-Zip",
		"7f454c46": "ELF",
		"53514c69746520666f726d6174203300": "SQLite",
	};
	return (
		(Object.entries(types).find(([prefix]) => h.startsWith(prefix))?.[1] ||
			(tr ? "Bilinmiyor" : "Unknown")) +
		" · " +
		h +
		"\n" +
		(tr
			? "İmza eşleşmesi güvenlik garantisi vermez."
			: "A signature match does not establish safety.")
	);
}
