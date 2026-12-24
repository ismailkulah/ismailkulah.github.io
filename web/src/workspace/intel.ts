import ipaddr from "ipaddr.js";
import { parse as parseHost } from "tldts-icann";
import punycode from "punycode/punycode.js";
import { parse as csv } from "csv-parse/browser/esm/sync";

export type Evidence = { value: string; source: string; ref?: string };
export type Transfer = (e: Evidence[], example: boolean) => void;
export type Indicator = {
	kind: string;
	value: string;
	scope: string;
	parent: string;
	external: boolean;
	unicode: string;
};
export function normalize(input: string): Indicator | null {
	if (typeof input !== "string" || input.length > 2048) return null;
	const raw = input
		.trim()
		.replaceAll("[.]", ".")
		.replaceAll("[:] ", ":")
		.replaceAll("[:]", ":")
		.replace(/^hxxp/i, "http");
	if (!raw || /[\s\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(raw))
		return null;
	const item = (
		kind: string,
		value: string,
		scope = "",
		parent = "",
		external = false,
		unicode = "",
	) => ({ kind, value, scope, parent, external, unicode });
	if (/^cve-\d{4}-\d{4,12}$/i.test(raw))
		return item("CVE", raw.toUpperCase(), "", "", true);
	if (/^[a-f\d]+$/i.test(raw) && [32, 40, 64].includes(raw.length))
		return item(
			raw.length === 32 ? "MD5" : raw.length === 40 ? "SHA1" : "SHA256",
			raw.toLowerCase(),
			"",
			"",
			true,
		);
	try {
		if (/^https?:\/\//i.test(raw)) {
			const url = new URL(raw);
			const host = normalize(url.hostname);
			if (!host || !["IPv4", "IPv6", "DNS"].includes(host.kind)) return null;
			return item("URL", url.origin + url.pathname, "", host.value);
		}
		const v = raw
			.replace(/^\[([^\]]+:.*)\]$/, "$1")
			.replace(/\.$/, "")
			.toLowerCase();
		if (v.includes(":") || /^[\d.]+$/.test(v)) {
			if (
				v.includes("%") ||
				(!v.includes(":") && !ipaddr.IPv4.isValidFourPartDecimal(v))
			)
				return null;
			const addr = ipaddr.parse(v);
			return item(
				addr.kind() === "ipv4" ? "IPv4" : "IPv6",
				addr.toString(),
				addr.range(),
				"",
				addr.range() === "unicast",
			);
		}
		if (!/^[\p{L}\p{M}\d.-]+$/u.test(v) || !v.includes(".")) return null;
		const host = new URL("https://" + v).hostname;
		if (
			host.length > 253 ||
			/^[0-9.]+$/.test(host) ||
			!host
				.split(".")
				.every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))
		)
			return null;
		const parsed = parseHost(host);
		const external =
			!!parsed.isIcann &&
			!!parsed.domain &&
			!/(^|\.)example\.(com|org|net)$/.test(host);
		return item(
			"DNS",
			host,
			external ? "ICANN" : "local / reserved",
			parsed.domain || "",
			external,
			punycode.toUnicode(host),
		);
	} catch {
		return null;
	}
}
export function rowsFromText(text: string, source: string): Evidence[] {
	if (text.length > 1000000) throw Error("1 MB");
	const data = text.trim();
	if (data.startsWith("{") || data.startsWith("[{") || /^\[\s*\{/.test(data)) {
		const docs = JSON.parse(data);
		const out: Evidence[] = [];
		for (const obj of Array.isArray(docs) ? docs : [docs]) {
			const doc = obj?.result || obj;
			if (!doc) continue;
			const items = doc.indicators ||
				doc.iocs ||
				doc.rows ||
				doc.objects || [doc];
			if (!Array.isArray(items)) continue;
			for (const x of items) {
				const v =
					x?.value ||
					x?.indicator ||
					x?.ioc ||
					x?.pattern?.match(/^\[[^=]+?=\s*'([^']+)'\]$/)?.[1];
				if (typeof v === "string")
					out.push({
						value: v.replace(/^(?:IPv4|IPv6|SHA-256|SHA-1|MD5|DNS|URL) /, ""),
						source,
						ref: "#" + (out.length + 1),
					});
			}
		}
		return out;
	}
	if (/^(?:type,|value,|indicator,|ioc,)/i.test(data)) {
		const records = csv(data, {
			columns: true,
			bom: true,
			trim: true,
			skip_empty_lines: true,
		}) as Record<string, string>[];
		return records.map((row, i) => ({
			source,
			ref: "#" + (i + 1),
			value: row.value || row.ioc || row.indicator || "",
		}));
	}
	return data
		.split(/[\r\n\t ]+/)
		.filter(Boolean)
		.map((value, i) => ({ value, source, ref: "#" + (i + 1) }));
}
export function group(items: Evidence[]) {
	const map = new Map<
		string,
		Indicator & { sources: Map<string, Set<string>>; count: number }
	>();
	let rejected = 0;
	function add(e: Evidence, derive: boolean) {
		const i = normalize(e.value);
		if (!i) {
			rejected++;
			return;
		}
		const row = map.get(i.value) || {
			...i,
			count: 0,
			sources: new Map<string, Set<string>>(),
		};
		row.count++;
		const refs = row.sources.get(e.source) || new Set<string>();
		if (e.ref && refs.size < 80) refs.add(e.ref.slice(0, 140));
		row.sources.set(e.source, refs);
		map.set(i.value, row);
		if (derive && i.kind === "URL")
			add({ ...e, value: i.parent, ref: "URL · " + (e.ref || "") }, false);
	}
	for (const e of items) add(e, true);
	return { rows: [...map.values()], rejected };
}
export function providers(i: Indicator) {
	if (!i.external) return [];
	const v = encodeURIComponent(i.value),
		ip = i.kind.startsWith("IP"),
		dns = i.kind === "DNS";
	if (i.kind === "CVE")
		return [
			["NVD", "https://nvd.nist.gov/vuln/detail/" + v],
			["FIRST EPSS", "https://api.first.org/data/v1/epss?cve=" + v],
		];
	const sites = [
		[
			"VirusTotal",
			"https://www.virustotal.com/gui/" +
				(ip ? "ip-address" : dns ? "domain" : "file") +
				"/" +
				v,
		],
		[
			"OTX",
			"https://otx.alienvault.com/indicator/" +
				(ip ? i.kind : dns ? "domain" : "file") +
				"/" +
				v,
		],
		["ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%3A" + v],
	];
	if (ip)
		sites.push(
			["AbuseIPDB", "https://www.abuseipdb.com/check/" + v],
			["GreyNoise", "https://viz.greynoise.io/ip/" + v],
		);
	if (dns) sites.push(["URLhaus", "https://urlhaus.abuse.ch/host/" + v + "/"]);
	if (i.kind === "SHA256")
		sites.push(["MalwareBazaar", "https://bazaar.abuse.ch/sample/" + v + "/"]);
	return sites;
}
