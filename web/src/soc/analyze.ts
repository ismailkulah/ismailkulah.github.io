type Cell = string | number;
type Entry = { n: number; s: string };
type Fields = Record<string, unknown>;
const stamp = /\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)/i;
const iso = (n: number) => new Date(n).toISOString();
const hashes = /\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi;
const ips = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
function scope(ip: string) {
	const [a, b, c] = ip.split(".").map(Number);
	if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))
		return "Private";
	if (a === 127) return "Loopback";
	if (a === 169 && b === 254) return "Link-local";
	if (a === 100 && b >= 64 && b <= 127) return "CGNAT";
	if (
		(a === 192 && b === 0 && c === 2) ||
		(a === 198 && b === 51 && c === 100) ||
		(a === 203 && b === 0 && c === 113)
	)
		return "Documentation";
	if (a >= 224 || a === 0) return "Reserved / multicast";
	return "Other";
}
function indicators(s: string) {
	const raw = s.replaceAll("[.]", ".").replace(/hxxp/gi, "http");
	const out: string[][] = [];
	for (const h of raw.match(hashes) || [])
		out.push([
			h.length === 64 ? "SHA-256" : h.length === 40 ? "SHA-1" : "MD5",
			h.toLowerCase(),
		]);
	for (const ip of raw.match(ips) || [])
		if (ip.split(".").every((x) => +x < 256)) out.push(["IPv4", ip]);
	for (const u of raw.match(/https?:\/\/[^\s<>"']+/gi) || [])
		out.push(["URL", u]);
	for (const e of raw.match(/[\w.+-]{1,128}@[\w.-]{1,253}\.[a-z]{2,63}\b/gi) ||
		[])
		out.push(["Email", e]);
	for (const d of raw.match(/\b(?:[a-z\d-]{1,63}\.)+[a-z]{2,63}\b/gi) || [])
		out.push(["DNS", d.toLowerCase()]);
	return out;
}
export function analyze(id: string, input: string, tr = true) {
	const t = (a: string, b: string) => (tr ? a : b);
	if (!input.trim() || input.length > 2000000) throw Error();
	let lines: Entry[] = input
		.split(/\r?\n/)
		.map((s, i) => ({ s: s.trim(), n: i + 1 }))
		.filter((e) => e.s);
	if (lines.length > 20000) throw Error();
	const skipped: number[] = [];
	const rows: Cell[][] = [];
	const line = t("Satır", "Line"),
		count = t("Adet", "Count"),
		value = t("Değer", "Value"),
		type = t("Tür", "Type");
	function done(...columns: string[]) {
		return { columns, rows, skipped, total: lines.length };
	}
	const groups = new Map<
		string,
		{
			key: Cell[];
			nums: number[];
			sum: number;
			distinct: Set<string>;
			times: number[];
		}
	>();
	function group(key: Cell[], n: number) {
		const k = JSON.stringify(key);
		if (!groups.has(k))
			groups.set(k, { key, nums: [], sum: 0, distinct: new Set(), times: [] });
		const g = groups.get(k)!;
		g.nums.push(n);
		return g;
	}
	function counts(...columns: string[]) {
		for (const g of groups.values())
			rows.push([...g.key, g.nums.length, [...new Set(g.nums)].join(", ")]);
		rows.sort((a, b) => Number(b.at(-2)) - Number(a.at(-2)));
		return done(...columns, count, line);
	}
	if (["ioc", "hashlist", "ip-scope", "match"].includes(id)) {
		const watch = new Set(
			id === "match"
				? lines
						.shift()!
						.s.split(",")
						.map((v) => {
							const x = v
								.trim()
								.replaceAll("[.]", ".")
								.replace(/^hxxp/i, "http");
							return x.includes("/") || x.includes("@") ? x : x.toLowerCase();
						})
				: [],
		);
		for (const { s, n } of lines)
			for (const [kind, v] of indicators(s)) {
				if (
					(id === "match" && !watch.has(v)) ||
					(id === "hashlist" && !["MD5", "SHA-1", "SHA-256"].includes(kind)) ||
					(id === "ip-scope" && kind !== "IPv4")
				)
					continue;
				group([id === "ip-scope" ? scope(v) : kind, v], n);
			}
		return counts(type, value);
	}
	if (id === "diff") {
		const lists = input.split(/^---\s*$/m);
		if (lists.length !== 2) throw Error();
		const [a, b] = lists.map(
			(x) =>
				new Set(
					x
						.split("\n")
						.map((y) => y.trim())
						.filter(Boolean),
				),
		);
		for (const x of new Set([...a, ...b]))
			rows.push([
				!a.has(x)
					? t("Yeni", "Added")
					: !b.has(x)
						? t("Silinen", "Removed")
						: t("Ortak", "Shared"),
				x,
			]);
		return done(type, value);
	}
	if (id === "headers") {
		const keys = [
			"content-security-policy",
			"strict-transport-security",
			"x-content-type-options",
			"x-frame-options",
			"referrer-policy",
			"permissions-policy",
			"cross-origin-opener-policy",
		];
		for (const k of keys) {
			const hits = lines.filter((x) => x.s.toLowerCase().startsWith(k + ":"));
			rows.push([
				k,
				hits.length,
				hits.map((x) => x.s.slice(k.length + 1).trim()).join("\n") ||
					t("Yok veya boş", "Missing or empty"),
			]);
		}
		return done(t("Başlık", "Header"), count, value);
	}
	if (["timeline", "gaps", "burst"].includes(id)) {
		const events = lines
			.map((e) => ({ ...e, time: Date.parse(e.s.match(stamp)?.[0] || "") }))
			.filter((e) => {
				if (Number.isFinite(e.time)) return true;
				skipped.push(e.n);
				return false;
			})
			.sort((a, b) => a.time - b.time);
		events.forEach((e, i) => {
			if (id === "timeline") rows.push([iso(e.time), e.n, e.s]);
			if (id === "burst") group([iso(e.time).slice(0, 16) + "Z"], e.n);
			if (id === "gaps" && i)
				rows.push([
					(e.time - events[i - 1].time) / 1000,
					iso(events[i - 1].time),
					iso(e.time),
					events[i - 1].n + " → " + e.n,
				]);
		});
		if (id === "burst") return counts("UTC");
		if (id === "gaps") {
			rows.sort((a, b) => Number(b[0]) - Number(a[0]));
			return done(t("Saniye", "Seconds"), "UTC A", "UTC B", line);
		}
		return done("UTC", line, value);
	}
	if (["handover", "syslog", "web-log", "ssh-log"].includes(id)) {
		for (const { n, s } of lines) {
			const web = s.match(
				/^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) ([^ ?]+)(?:\?[^ ]*)? [^"]+" (\d{3}) /,
			);
			const ssh = s.match(
				/(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+)/,
			);
			const sys = s.match(
				/^(\w+ +\d+ \d\d:\d\d:\d\d) (\S+) ([^[: ]+)(?:\[(\d+)\])?: (.*)$/,
			);
			const parts = s.split("|").map((v) => {
				const x = v.trim().replaceAll("[.]", ".").replace(/^hxxp/i, "http");
				return x.includes("/") || x.includes("@") ? x : x.toLowerCase();
			});
			if (id === "web-log" && web) group([web[4], web[2], web[3], web[1]], n);
			else if (id === "ssh-log" && ssh) {
				const g = group([ssh[3], ssh[4]], n);
				g.sum += Number(ssh[1] === "Failed");
				g.distinct.add(ssh[2]);
			} else if (id === "syslog" && sys)
				rows.push([...sys.slice(1).map((v) => v || ""), n]);
			else if (id === "handover" && parts.length === 5)
				rows.push([
					/^(closed|kapalı|resolved)$/i.test(parts[3]) ? "✓" : "→",
					...parts,
				]);
			else skipped.push(n);
		}
		if (id === "web-log")
			return counts("HTTP", t("Yöntem", "Method"), t("Yol", "Path"), "IP");
		if (id === "syslog")
			return done(
				t("Saat", "Time"),
				"Host",
				t("Süreç", "Process"),
				"PID",
				value,
				line,
			);
		if (id === "handover") {
			rows.sort(
				(a, b) =>
					String(a[0]).charCodeAt(0) - String(b[0]).charCodeAt(0) ||
					String(a[2]).localeCompare(String(b[2])),
			);
			return done(
				t("Takip", "Follow-up"),
				"ID",
				t("Öncelik", "Priority"),
				t("Sorumlu", "Owner"),
				t("Durum", "Status"),
				t("Sonraki adım", "Next step"),
			);
		}
		for (const g of groups.values())
			rows.push([
				...g.key,
				g.sum,
				g.nums.length - g.sum,
				[...g.distinct].join(", "),
				g.nums.join(", "),
			]);
		return done(
			t("Hesap", "User"),
			"IP",
			"Failed",
			"Accepted",
			t("Yöntem", "Method"),
			line,
		);
	}
	if (input.trimStart().startsWith("[")) {
		const arr = JSON.parse(input);
		if (!Array.isArray(arr) || arr.length > 20000) throw Error();
		lines = arr.map((x, i) => ({ s: JSON.stringify(x), n: i + 1 }));
	}
	const processes = new Map<
		string,
		{ parent: string; name: string; n: number }
	>();
	const events: {
		time: number;
		n: number;
		user: string;
		ip: string;
		result: string;
	}[] = [];
	for (const { s, n } of lines) {
		try {
			const obj: Fields = JSON.parse(s);
			if (!obj || Array.isArray(obj) || typeof obj !== "object") throw Error();
			function read(k: string) {
				const v = obj[k];
				if (
					(typeof v !== "number" && typeof v !== "string") ||
					!String(v).trim()
				)
					throw Error();
				return String(v).trim();
			}
			if (id === "fields") {
				for (const [k, v] of Object.entries(obj)) {
					const g = group([k], n);
					g.distinct.add(JSON.stringify(v));
					g.times.push(
						["string", "number", "boolean", "object", "array", "null"].indexOf(
							v === null ? "null" : Array.isArray(v) ? "array" : typeof v,
						),
					);
				}
			} else if (id === "traffic") {
				const amount = Number(read("bytes"));
				if (!Number.isSafeInteger(amount) || amount < 0) throw Error();
				group([read("src"), read("dst")], n).sum += amount;
			} else if (id === "dns-log") {
				const client = read("client"),
					q = read("query"),
					rcode = read("rcode");
				const g = group([client], n);
				g.sum += Number(rcode.toUpperCase() === "NXDOMAIN");
				g.distinct.add(q.toLowerCase());
			} else if (id === "windows") {
				group(
					[
						read("EventID"),
						read("Computer"),
						String(obj.TargetUserName ?? "—"),
					],
					n,
				);
			} else if (id === "process") {
				const pid = read("pid");
				if (processes.has(pid)) throw Error();
				processes.set(pid, { parent: read("ppid"), name: read("name"), n });
			} else {
				const raw = read("time"),
					time = Date.parse(raw);
				if (!stamp.test(raw) || !Number.isFinite(time)) throw Error();
				if (id === "alerts")
					group([read("rule"), read("host")], n).times.push(time);
				else {
					const result = read("result").toLowerCase();
					if (!["failure", "success"].includes(result)) throw Error();
					events.push({ time, n, user: read("user"), ip: read("ip"), result });
				}
			}
		} catch {
			skipped.push(n);
		}
	}
	if (id === "windows") return counts("Event ID", "Host", "TargetUserName");
	if (id === "process") {
		for (const [pid, p] of processes) {
			const seen = new Set([pid]);
			let next = p.parent;
			while (next !== "0" && processes.has(next) && !seen.has(next)) {
				seen.add(next);
				next = processes.get(next)!.parent;
			}
			rows.push([
				pid,
				p.name,
				p.parent,
				processes.get(p.parent)?.name || "—",
				next === "0"
					? "—"
					: seen.has(next)
						? t("Döngü", "Loop")
						: t("Eksik PID ", "Missing PID ") + next,
				p.n,
			]);
		}
		return done(
			"PID",
			t("Süreç", "Process"),
			"PPID",
			t("Üst süreç", "Parent"),
			t("Bulgu", "Finding"),
			line,
		);
	}
	if (id === "auth") {
		const fails = new Map<string, typeof events>();
		for (const e of events.sort((a, b) => a.time - b.time)) {
			const k = JSON.stringify([e.ip, e.user]);
			const list = fails.get(k) || [];
			if (e.result === "failure") {
				list.push(e);
				fails.set(k, list);
				continue;
			}
			const recent = list.filter((x) => e.time - x.time <= 600000);
			if (recent.length >= 3)
				rows.push([
					e.user,
					e.ip,
					recent.length,
					iso(e.time),
					[...recent.map((x) => x.n), e.n].join(", "),
				]);
			fails.delete(k);
		}
		return done(
			t("Hesap", "User"),
			"IP",
			t("Hata", "Failures"),
			t("Başarı UTC", "Success UTC"),
			line,
		);
	}
	for (const g of groups.values()) {
		const n = g.nums.length;
		if (id === "alerts")
			rows.push([
				...g.key,
				n,
				iso(Math.min(...g.times)),
				iso(Math.max(...g.times)),
				g.nums.join(", "),
			]);
		if (id === "fields")
			rows.push([
				...g.key,
				n,
				lines.length - skipped.length - n,
				g.distinct.size,
				[...new Set(g.times)]
					.map(
						(k) =>
							["string", "number", "boolean", "object", "array", "null"][k],
					)
					.join(", "),
			]);
		if (id === "traffic") {
			if (!Number.isSafeInteger(g.sum)) throw Error();
			rows.push([...g.key, n, g.sum, (g.sum / 1048576).toFixed(3)]);
		}
		if (id === "dns-log")
			rows.push([
				...g.key,
				n,
				g.distinct.size,
				g.sum,
				((100 * g.sum) / n).toFixed(1) + "%",
			]);
	}
	if (id === "fields")
		return done(
			t("Alan", "Field"),
			count,
			t("Eksik", "Missing"),
			t("Farklı", "Distinct"),
			type,
		);
	if (id === "alerts")
		return done(
			t("Kural", "Rule"),
			"Host",
			count,
			t("İlk UTC", "First UTC"),
			t("Son UTC", "Last UTC"),
			line,
		);
	rows.sort((a, b) => Number(b[3]) - Number(a[3]));
	if (id === "traffic")
		return done(
			t("Kaynak", "Source"),
			t("Hedef", "Destination"),
			count,
			"Bytes",
			"MiB",
		);
	return done(
		t("İstemci", "Client"),
		count,
		t("Farklı sorgu", "Distinct queries"),
		"NXDOMAIN",
		"%",
	);
}
export function csv(data: Cell[][]) {
	return data
		.map((row) =>
			row
				.map((x) => {
					const s = String(x);
					return (
						'"' +
						((/^\s*[=+@-]/.test(s) ? "'" : "") + s).replaceAll('"', '""') +
						'"'
					);
				})
				.join(","),
		)
		.join("\r\n");
}
