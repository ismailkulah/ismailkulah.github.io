import { lab } from "./lab/catalog.ts";
import { soc } from "./soc/catalog.ts";
import { extra } from "./extra.ts";
export const catalog = [
['workspace','SOC','Siber güvenlik çalışma alanı','Cybersecurity workspace','Sigma Studio · ATT&CK · Vaka · KEV','Sigma Studio · ATT&CK · Cases · KEV'],
	[
		"phishing",
		"EML",
		"Phishing Analyzer Pro",
		"Phishing Analyzer Pro",
		"EML, MSG, QR ve ek incelemesi",
		"EML, MSG, QR and attachment review",
	],
	[
		"time",
		"UTC",
		"Zaman dönüştürücü",
		"Time converter",
		"Unix, UTC ve İstanbul saati",
		"Unix, UTC and Istanbul time",
	],
	[
		"hash",
		"SHA",
		"Dosya doğrulama",
		"Verify a file",
		"SHA-256 veya SHA-512 ile karşılaştır",
		"Compare SHA-256 or SHA-512",
	],
	[
		"password",
		"***",
		"Parola üretici",
		"Password generator",
		"16–128 karakter, cihazında üretilir",
		"16–128 characters, generated locally",
	],
	[
		"json",
		"{ }",
		"JSON editörü",
		"JSON editor",
		"Doğrula, biçimlendir veya sıkıştır",
		"Validate, format or minify",
	],
	[
		"base64",
		"64",
		"Base64 çevirici",
		"Base64 converter",
		"UTF-8 metin kodla ve çöz",
		"Encode and decode UTF-8 text",
	],
	['detection','MITRE','Tespit laboratuvarı','Detection lab','ATT&CK · Sigma · SIEM / EDR','ATT&CK · Sigma · SIEM / EDR'],...lab,
	...soc,
	...extra,
] as const;
export function password(size: number) {
	if (!Number.isInteger(size) || size < 16 || size > 128) throw Error();
	const chars =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	return Array.from(
		crypto.getRandomValues(new Uint8Array(size)),
		(x) => chars[x & 63],
	).join("");
}
export function transform(text: string, json: boolean, reverse: boolean) {
	if (text.length > 100000) throw Error();
	if (json) {
		JSON.parse(text);
		// Preserve numeric literals and duplicate keys during whitespace changes.
		let depth = 0,
			result = "";
		const line = () => (reverse ? "" : "\n" + "  ".repeat(depth));
		for (const [token] of text.matchAll(/"(?:\\.|[^"\\])*"|[^\s]/gu)) {
			if (token === "{" || token === "[") {
				if (++depth > 64) throw Error();
				result += token + line();
			} else if (token === "}" || token === "]") {
				depth--;
				result += line() + token;
			} else
				result +=
					token +
					(token === "," ? line() : token === ":" && !reverse ? " " : "");
		}
		return result;
	}
	if (reverse)
		return new TextDecoder("utf-8", { fatal: true }).decode(
			Uint8Array.from(atob(text), (c) => c.charCodeAt(0)),
		);
	return btoa(
		Array.from(new TextEncoder().encode(text), (n) =>
			String.fromCharCode(n),
		).join(""),
	);
}
