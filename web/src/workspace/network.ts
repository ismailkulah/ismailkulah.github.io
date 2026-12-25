import "reflect-metadata";
import { X509Certificate } from "@peculiar/x509";
import { md5 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { inspect } from "../soc/forensic";
import { decode } from "../lab/binary";
import ipaddr from "ipaddr.js";
const text = new TextDecoder();
class Cursor {
	p = 0;
	constructor(readonly b: Uint8Array) {}
	take(n: number) {
		if (n < 0 || this.p + n > this.b.length) throw Error();
		this.p += n;
		return this.b.subarray(this.p - n, this.p);
	}
	num(n = 1) {
		return this.take(n).reduce((a, b) => a * 256 + b, 0);
	}
	vector(n = 2) {
		return new Cursor(this.take(this.num(n)));
	}
	get left() {
		return this.b.length - this.p;
	}
	list(width = 2) {
		const a: number[] = [];
		while (this.left) a.push(this.num(width));
		return a;
	}
}
const clean = (n: number) => !(n >> 8 === (n & 255) && (n & 15) === 10);
const hex = (v: number[]) =>
	v.map((x) => x.toString(16).padStart(4, "0")).join(",");
const short = (v: string) =>
	v ? bytesToHex(sha256(utf8ToBytes(v))).slice(0, 12) : "000000000000";
function hello(c: Cursor) {
	const version = c.num(2);
	c.take(32);
	c.vector(1);
	const suites = c.vector().list().filter(clean);
	c.vector(1);
	const exts: number[] = [];
	let groups: number[] = [],
		formats: number[] = [],
		algs: number[] = [],
		versions: number[] = [],
		name = "",
		alpn = "00";
	if (c.left) {
		const ext = c.vector();
		while (ext.left) {
			const id = ext.num(2),
				d = ext.vector();
			if (!clean(id)) continue;
			exts.push(id);
			if (id === 0) {
				const names = d.vector();
				if (names.num() === 0)
					name = text.decode(names.vector().b).slice(0, 253);
			}
			if (id === 10) groups = d.vector().list().filter(clean);
			if (id === 11) formats = d.vector(1).list(1);
			if (id === 13) algs = d.vector().list().filter(clean);
			if (id === 43) versions = d.vector(1).list().filter(clean);
			if (id === 16) {
				const a = d.vector().vector(1).b;
				if (a.length) {
					const pair = String.fromCharCode(a[0], a[a.length - 1]);
					alpn = /^[a-z0-9]{2}$/i.test(pair)
						? pair
						: bytesToHex(a).slice(0, 1) + bytesToHex(a).slice(-1);
				}
			}
		}
	}
	const raw = [
		version,
		...[suites, exts, groups, formats].map((x) => x.join("-")),
	].join(",");
	const ver = versions.length ? Math.max(...versions) : version;
	const tag =
		(
			{ 768: "s3", 769: "10", 770: "11", 771: "12", 772: "13" } as Record<
				number,
				string
			>
		)[ver] || "00";
	const two = (v: number[]) => String(Math.min(v.length, 99)).padStart(2, "0");
	const sorted = (v: number[]) => hex([...v].sort((a, b) => a - b));
	const xs = sorted(exts.filter((i) => i !== 0 && i !== 16));
	const ja4 =
		"t" +
		tag +
		(exts.includes(0) ? "d" : "i") +
		two(suites) +
		two(exts) +
		alpn +
		"_" +
		short(sorted(suites)) +
		"_" +
		short(xs && algs.length ? xs + "_" + hex(algs) : xs);
	return {
		name,
		ja3: bytesToHex(md5(utf8ToBytes(raw))),
		ja4,
		detail: "ClientHello · JA3 raw " + raw.slice(0, 1000),
	};
}
function event(ref: string, utc: string, src: string, dst: string) {
	if (
		!Number.isFinite(Date.parse(utc)) ||
		![src, dst].every((x) => x.length < 60 && ipaddr.isValid(x))
	)
		throw Error();
	return {
		ref,
		utc,
		src: ipaddr.parse(src).toString(),
		dst: ipaddr.parse(dst).toString(),
		sport: "",
		port: "",
		proto: "",
		kind: "",
		name: "",
		detail: "",
		ja3: "",
		ja4: "",
		subject: "",
		issuer: "",
		expires: "",
		validFrom: "",
		fingerprint: "",
		bytes: null as number | null,
		back: null as number | null,
		packet: false,
		attempt: false,
		tags: [] as string[],
	};
}
export type NetEvent = ReturnType<typeof event>;
function dns(b: Uint8Array, r: NetEvent) {
	const c = new Cursor(b);
	c.take(2);
	const flags = c.num(2);
	if (!c.num(2)) return;
	c.take(6);
	const labels = [];
	while (c.left) {
		const n = c.num();
		if (!n) break;
		if (n > 63 || c.p > 266) throw Error();
		labels.push(text.decode(c.take(n)));
	}
	const type = c.num(2);
	r.kind = "DNS";
	r.name = labels.join(".");
	r.detail =
		(flags & 32768
			? "Response · " + ((flags & 15) === 3 ? "NXDOMAIN" : flags & 15)
			: "Query") +
		" · QTYPE " +
		type;
}
function tls(b: Uint8Array, r: NetEvent) {
	const stream = new Cursor(b);
	while (stream.left >= 5 && stream.num() === 22) {
		stream.take(2);
		const record = stream.vector();
		while (record.left) {
			const k = record.num(),
				data = record.vector(3);
			if (k === 1) {
				Object.assign(r, hello(data));
				r.kind = "TLS";
				return;
			}
			if (k === 11) {
				const leaf = data.vector(3).vector(3).b,
					cert = new X509Certificate(new Uint8Array(leaf).buffer);
				Object.assign(r, {
					kind: "TLS",
					subject: cert.subject,
					issuer: cert.issuer,
					expires: cert.notAfter.toISOString(),
					validFrom: cert.notBefore.toISOString(),
					fingerprint: bytesToHex(sha256(leaf)),
					detail: "X.509 · " + cert.serialNumber,
				});
				return;
			}
		}
	}
}
async function capture(buf: ArrayBuffer, file: string, ng: boolean) {
	const result = ng ? await decode("pcapng", buf) : await inspect("pcap", buf);
	const b = new Uint8Array(buf),
		v = new DataView(buf);
	const rows = result.rows.map((a) => {
		const r = event(
			file + " @ " + a[a.length - 1],
			String(a[ng ? 0 : 1]),
			String(a[ng ? 2 : 3]),
			String(a[ng ? 3 : 5]),
		);
		r.proto = String(a[ng ? 4 : 2]);
		r.kind = ng ? "PCAPNG" : "PCAP";
		r.sport = String(a[ng ? 5 : 4]);
		r.port = String(a[6]);
		r.packet = true;
		r.bytes = Number(a[ng ? 7 : 8]);
		const start = Number(a[a.length - 1]) + (ng ? 28 : 16),
			stop = start + r.bytes;
		const ip = start + (v.getUint16(start + 12) === 33024 ? 18 : 14),
			p = ip + 4 * (b[ip] & 15),
			end = Math.min(stop, ip + v.getUint16(ip + 2));
		if (v.getUint16(ip + 6) & 16383) {
			r.detail = "IP fragment";
			return r;
		}
		try {
			if (r.proto === "UDP" && p + 8 <= end && [r.sport, r.port].includes("53"))
				dns(b.subarray(p + 8, Math.min(end, p + v.getUint16(p + 4))), r);
			if (r.proto === "TCP" && p + 20 <= end) {
				const h = 4 * (b[p + 12] >> 4);
				if (h < 20 || p + h > end) throw Error();
				r.detail = "Flags 0x" + b[p + 13].toString(16);
				r.attempt = (b[p + 13] & 18) === 2;
				const data = b.subarray(p + h, end);
				if (data[0] === 22 && data[1] === 3) tls(data, r);
				else if (r.port === "53" || r.sport === "53") {
					if (data.length > 14) dns(data.subarray(2), r);
				} else if (data.length) {
					const s = text.decode(data.subarray(0, 8192)),
						method = s.match(/^(GET|POST|HEAD|PUT|OPTIONS|DELETE) /);
					if (method) {
						r.kind = "HTTP";
						r.name = s.match(/\nHost:\s*([^\s:]+)/i)?.[1] || "";
						r.detail = method[1];
					}
				}
			}
		} catch {
			r.detail += " · incomplete";
			r.tags.push("Partial");
		}
		return r;
	});
	return { rows, skipped: result.skipped.length };
}
function str(x: unknown) {
	return (typeof x === "string" || typeof x === "number") && x !== "-"
		? String(x).slice(0, 500)
		: "";
}
function date(x: unknown) {
	const s = str(x);
	if (!s) return "";
	const n = /^\d+(\.\d+)?$/.test(s) ? +s * 1000 : Date.parse(s);
	return Number.isFinite(n) && Math.abs(n) < 8.64e15
		? new Date(n).toISOString()
		: "";
}
export function logRows(s: string, file: string) {
	let fields: string[] = [],
		skipped = 0;
	const rows: NetEvent[] = [];
	for (const [i, line] of s.split(/\r?\n/).entries()) {
		if (!line.trim()) continue;
		if (line.startsWith("#fields")) fields = line.split("\t").slice(1);
		if (line.startsWith("#")) continue;
		if (i > 100000 || rows.length >= 30000) throw Error();
		try {
			const a = line.split("\t");
			const x = line.trim().startsWith("{")
				? JSON.parse(line)
				: Object.fromEntries(fields.map((k, j) => [k, a[j]]));
			const zeek = !!x["id.orig_h"],
				tls = x.tls || {},
				dns = x.dns || {},
				f = x.flow || {};
			const r = event(
				file + " #" + (i + 1),
				date(x.ts ?? x.timestamp),
				str(x["id.orig_h"] || x.src_ip),
				str(x["id.resp_h"] || x.dest_ip),
			);
			r.port = str(x["id.resp_p"] ?? x.dest_port);
			r.sport = str(x["id.orig_p"] ?? x.src_port);
			r.proto = str(x.proto).toUpperCase();
			r.kind = str(
				x.event_type ||
					x._path ||
					(x.query ? "dns" : x.server_name ? "tls" : x.host ? "http" : "conn"),
			).toUpperCase();
			if (r.kind === "SSL") r.kind = "TLS";
			r.name = str(
				x.query ||
					dns.rrname ||
					dns.queries?.[0]?.rrname ||
					x.server_name ||
					tls.sni ||
					x.host ||
					x.http?.hostname,
			);
			const amount = (v: unknown) => {
				const n = str(v);
				if (!n) return null;
				if (!Number.isSafeInteger(+n) || +n < 0) throw Error();
				return +n;
			};
			r.bytes = amount(
				x.orig_bytes ?? (r.kind === "FLOW" ? f.bytes_toserver : null),
			);
			r.back = amount(
				x.resp_bytes ?? (r.kind === "FLOW" ? f.bytes_toclient : null),
			);
			r.attempt = ["CONN", "FLOW"].includes(r.kind);
			r.ja3 = str(tls.ja3?.hash || x.ja3 || x["ja3.hash"]);
			r.ja4 = str(tls.ja4 || x.ja4);
			r.subject = str(tls.subject || x.subject || x["certificate.subject"]);
			r.issuer = str(tls.issuerdn || x.issuer || x["certificate.issuer"]);
			r.expires = date(
				tls.notafter || x["certificate.not_valid_after"] || x.not_valid_after,
			);
			r.validFrom = date(
				tls.notbefore ||
					x["certificate.not_valid_before"] ||
					x.not_valid_before,
			);
			r.fingerprint = str(
				tls.fingerprint ||
					(Array.isArray(x.cert_chain_fuids)
						? x.cert_chain_fuids[0]
						: str(x.cert_chain_fuids).split(",")[0]),
			);
			r.detail = [
				zeek ? "Zeek" : "EVE",
				x.uid || x.flow_id,
				x.conn_state,
				x.rcode_name,
				dns.rcode,
				x.qtype_name,
				dns.rrtype,
				x.alert?.signature,
				x.http?.http_method,
				x.method,
				tls.version,
				x.version,
			]
				.map(str)
				.filter(Boolean)
				.join(" · ");
			if (x.alert) r.tags.push("IDS");
			rows.push(r);
		} catch {
			skipped++;
		}
	}
	return { rows, skipped };
}
export async function parseFile(f: File) {
	const buf = await f.arrayBuffer(),
		magic = bytesToHex(new Uint8Array(buf, 0, Math.min(4, buf.byteLength)));
	if (
		["a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a"].includes(magic)
	)
		return capture(buf, f.name, magic === "0a0d0d0a");
	return logRows(text.decode(buf), f.name);
}
function internal(ip: string) {
	return ["private", "uniqueLocal", "linkLocal"].includes(
		ipaddr.parse(ip).range(),
	);
}
export function assess(rows: NetEvent[]) {
	rows.sort((a, b) => a.utc.localeCompare(b.utc));
	const volumes = new Map<string, number>();
	const channel = (r: NetEvent, reverse = false) =>
		JSON.stringify([
			r.ref.split(" @ ")[0],
			r.proto,
			...(reverse
				? [r.dst, r.port, r.src, r.sport]
				: [r.src, r.sport, r.dst, r.port]),
		]);
	for (const r of rows)
		if (r.packet) {
			const k = channel(r);
			volumes.set(k, (volumes.get(k) || 0) + (r.bytes ?? 0));
		}
	const pairs = new Map<string, NetEvent[]>();
	for (const r of rows) {
		if (r.kind === "DNS" && r.name.split(".").some((x) => x.length >= 40))
			r.tags.push("DNS ≥40");
		if (/NXDOMAIN/i.test(r.detail)) r.tags.push("NXDOMAIN");
		if (
			(r.expires && r.expires < r.utc) ||
			(r.validFrom && r.validFrom > r.utc)
		)
			r.tags.push("TLS date");
		const out = r.packet ? volumes.get(channel(r)) : r.bytes,
			inbound = r.packet ? (volumes.get(channel(r, true)) ?? 0) : r.back;
		if (
			out != null &&
			inbound != null &&
			out >= 10485760 &&
			out > 10 * inbound &&
			internal(r.src) &&
			!internal(r.dst)
		)
			r.tags.push("Upload ≥10 MiB");
		if (!r.attempt) continue;
		const key = JSON.stringify([r.src, r.dst, r.port, r.proto, r.kind]);
		const a = pairs.get(key) || [];
		a.push(r);
		pairs.set(key, a);
	}
	for (const a of pairs.values()) {
		const unique = a.filter((r, i) => !i || r.utc !== a[i - 1].utc);
		if (unique.length < 5) continue;
		const gaps = unique
			.slice(1)
			.map((r, i) => (Date.parse(r.utc) - Date.parse(unique[i].utc)) / 1000);
		const mean = gaps.reduce((s, n) => s + n, 0) / gaps.length;
		const cv =
			Math.sqrt(gaps.reduce((s, n) => s + (n - mean) ** 2, 0) / gaps.length) /
			mean;
		if (mean >= 5 && cv <= 0.15)
			for (const r of a)
				r.tags.push(
					"Periodic · " + mean.toFixed(1) + "s · CV " + cv.toFixed(2),
				);
	}
	return rows;
}
