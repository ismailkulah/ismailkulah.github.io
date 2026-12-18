import { parse } from "csv-parse/browser/esm/sync";
export const hunts = [
	[
		"Process Tree",
		"T1059.001",
		"Office → PowerShell",
		"ParentImage, Image",
		"where isnotempty(ParentImage) | summarize count() by Computer,ParentImage,Image",
	],
	[
		"Command Line",
		"T1059",
		"Kodlanmış komut veya geçici dizin",
		"Encoded command or temp path",
		'where CommandLine contains "-enc" or CommandLine contains "temp"',
	],
	[
		"PowerShell",
		"T1059.001",
		"Kodlanmış metin veya ScriptBlock",
		"Encoded text or ScriptBlock",
		'where EventID == 4104 or Image endswith "powershell.exe" or Image endswith "pwsh.exe"',
	],
	[
		"LOLBins",
		"T1218",
		"Sistem aracının olağandışı argümanları",
		"Unusual system utility arguments",
		'where Image has_any ("mshta","rundll32","regsvr32","msiexec") | project TimeGenerated,Computer,Image,CommandLine',
	],
	[
		"Beaconing",
		"T1071",
		"Aynı hedefe en az 5 bağlantı · aralık sapması ≤ %15",
		"At least 5 connections per target · interval CV ≤ 15%",
		"where isnotempty(DestinationIp) | summarize connections=count(), times=make_list(TimeGenerated) by Computer,DestinationIp,DestinationPort | where connections >= 5",
	],
	[
		"DNS Anomaly",
		"T1071.004",
		"En uzun DNS etiketi ≥ 32 karakter ve entropi ≥ 3,5 bit",
		"Longest DNS label ≥ 32 chars and entropy ≥ 3.5 bits",
		'where QueryName matches regex @"[^.]{32,}"',
	],
	[
		"Rare Event",
		"T1204.002",
		"En az 5 süreç içinde yalnız bir defa görülen imaj",
		"Image seen once in at least 5 processes",
		"where isnotempty(Image) | summarize n=count() by Image | where n == 1",
	],
	[
		"Lateral Movement",
		"T1021.001",
		"Uzaktan oturum · kaynak IP ve hedef bilgisayar",
		"Remote login · source IP and destination",
		"where EventID == 4624 and LogonType == 10 | project TimeGenerated, Computer, SourceIp, User",
	],
	[
		"Authentication",
		"T1110",
		"10 dakika içinde aynı hesap ve cihazda en az 3 başarısız giriş",
		"At least 3 failures per account and host in 10 minutes",
		"where EventID == 4625 | summarize n=count() by Computer,User,bin(TimeGenerated,10m) | where n >= 3",
	],
	[
		"Kerberos",
		"T1558.003",
		"4769 · RC4 servis bileti veya 10 dakikada en az 4 servis",
		"4769 · RC4 service ticket or 4 services in 10 minutes",
		"where EventID == 4769 | summarize services=dcount(ServiceName), encryption=make_set(TicketEncryptionType) by User,bin(TimeGenerated,10m)",
	],
	[
		"Persistence",
		"T1543.003",
		"Servis, görev veya Run anahtarı oluşumu",
		"Service, task or Run key creation",
		'where EventID in (7045,4697,4698) or TargetObject has "Run"',
	],
	[
		"Network",
		"T1571",
		"Tek hedefte 10 dakikada en az 5 farklı port",
		"At least 5 ports on one target in 10 minutes",
		"where isnotempty(DestinationPort) | summarize ports=dcount(DestinationPort) by Computer,DestinationIp,bin(TimeGenerated,10m) | where ports >= 5",
	],
	[
		"Data Transfer",
		"T1041",
		"Aynı hedefe 10 dakikada en az 50 MiB çıkış",
		"At least 50 MiB sent to one target in 10 minutes",
		"summarize bytes=sum(BytesOut) by Computer,DestinationIp,bin(TimeGenerated,10m) | where bytes >= 52428800",
	],
	[
		"Entity Timeline",
		"",
		"Cihaz veya kullanıcıya göre UTC zaman çizelgesi",
		"UTC timeline by host or user",
		"order by TimeGenerated asc",
	],
	[
		"Baseline",
		"",
		"Aynı cihazın ilk 5+ referans ölçümüne göre en az 3 kat artış ve z ≥ 3",
		"At least 3× growth and z ≥ 3 against 5+ reference readings per host",
		"where isnotnull(BytesOut) | summarize avg(BytesOut),stdev(BytesOut) by Computer,Phase",
	],
	[
		"IOC Correlation",
		"",
		"IP, alan adı veya SHA256 ile tam eşleşme",
		"Exact IP, domain or SHA256 match",
		"lookup kind=inner Watchlist on $left.DestinationIp == $right.IOC",
	],
	[
		"Attack Graph",
		"",
		"Kullanıcı, cihaz ve hedef arasındaki gözlenen ilişkiler",
		"Observed user, host and destination relationships",
		"summarize n=count() by User,Computer,DestinationIp,QueryName",
	],
];
export type EventRow = Record<string, string> & { row: string; utc: string };
export type Hit = {
	name: string;
	reason: string;
	ids: string[];
	tech: string;
	level: number;
};
export function sample() {
	const rows: Record<string, unknown>[] = [];
	const add = (x: Record<string, unknown>, s = rows.length * 2) =>
		rows.push({
			_time: new Date(Date.UTC(2026, 0, 12, 9, 0, s)).toISOString(),
			Computer: "LAB-07",
			User: "ada",
			...x,
		});
	for (const BytesOut of [950, 1000, 960, 1020, 1070])
		add({ Phase: "baseline", BytesOut });
	for (let i = 0; i < 3; i++) add({ EventID: 4625, SourceIp: "192.0.2.3" });
	add({ EventID: 4624, LogonType: 10, SourceIp: "192.0.2.3" });
	add({ EventID: 4769, ServiceName: "files$", TicketEncryptionType: "0x17" });
	add({ Image: "winword.exe", ParentImage: "explorer.exe", ProcessId: 42 });
	add({
		Image: "powershell.exe",
		ParentImage: "winword.exe",
		ParentProcessId: 42,
		ProcessId: 43,
		CommandLine:
			"powershell -EncodedCommand " +
			btoa(Array.from("Write-Output 'LAB'").join("\0") + "\0"),
	});
	add({
		Image: "mshta.exe",
		ParentImage: "powershell.exe",
		ParentProcessId: 43,
		CommandLine: "mshta.exe C:\\Temp\\demo.hta",
	});
	for (let i = 0; i < 3; i++)
		add({ Image: "notepad.exe", ParentImage: "explorer.exe" });
	add({ EventID: 7045, ServiceName: "LabAgent" });
	add({ QueryName: "abcdef0123456789abcdef0123456789.example.test" });
	for (let i = 0; i < 6; i++)
		add(
			{ DestinationIp: "203.0.113.8", DestinationPort: 443, BytesOut: 1100 },
			60 + i * 60,
		);
	for (const DestinationPort of [21, 22, 80, 443, 8443])
		add(
			{ DestinationIp: "198.51.100.5", DestinationPort },
			410 + (DestinationPort % 10),
		);
	add(
		{ DestinationIp: "203.0.113.15", DestinationPort: 443, BytesOut: 62914560 },
		480,
	);
	return rows.map((x) => JSON.stringify(x)).join("\n");
}
export function readEvents(raw: string) {
	const s = raw.trim();
	if (!s || s.length > 5000000) throw Error("1 B – 5 MB");
	const data = s.startsWith("[")
		? JSON.parse(s)
		: s.startsWith("{")
			? s
					.split(/\r?\n/)
					.filter(Boolean)
					.map((x) => JSON.parse(x))
			: parse(s, { columns: true, skip_empty_lines: true, trim: true });
	if (!Array.isArray(data) || !data.length || data.length > 20000)
		throw Error("1–20000");
	return data
		.map((o, i) => {
			if (
				!o ||
				Array.isArray(o) ||
				typeof o !== "object" ||
				Object.values(o).some((v) => v !== null && typeof v === "object")
			)
				throw Error("Flat JSON #" + (i + 1));
			const e = Object.fromEntries(
				Object.entries(o).map(([k, v]) => [k, String(v ?? "").trim()]),
			) as EventRow;
			const time = e._time || e.TimeGenerated || e.Timestamp || e.UtcTime;
			if (
				!time ||
				!Number.isFinite(Date.parse(time)) ||
				!/(Z|[+-]\d\d:\d\d)$/.test(time)
			)
				throw Error("ISO 8601 + UTC offset · #" + (i + 1));
			e.utc = new Date(time).toISOString();
			e.row = String(i + 1);
			e.Computer ||= e.DeviceName || e.host || "";
			e.User ||= e.AccountName || e.TargetUserName || "";
			e.Image ||= e.FileName || e.NewProcessName || "";
			e.ParentImage ||=
				e.InitiatingProcessFileName || e.ParentProcessName || "";
			e.CommandLine ||= e.ProcessCommandLine || "";
			e.SourceIp ||= e.IpAddress || "";
			e.DestinationIp ||= e.RemoteIP || "";
			e.DestinationPort ||= e.RemotePort || "";
			return e;
		})
		.sort((a, b) => a.utc.localeCompare(b.utc));
}
const file = (x: string) => x?.split(/[\\/]/).pop() || "";
const ms = (e: EventRow) => Date.parse(e.utc);
const avg = (a: number[]) => a.reduce((x, y) => x + y, 0) / a.length;
const sd = (a: number[], m: number) =>
	Math.sqrt(avg(a.map((x) => (x - m) ** 2)));
export function hunt(events: EventRow[], watch: string) {
	const out: Hit[][] = hunts.map(() => []);
	function hit(
		i: number,
		name: string,
		reason: string,
		rows: EventRow[],
		tech = hunts[i][1],
		level = 1,
	) {
		out[i].push({ name, reason, ids: rows.map((x) => x.row), tech, level });
	}
	const iocs = new Set(
		watch
			.toLowerCase()
			.split(/[\s,;]+/)
			.filter(Boolean),
	);
	const graph = new Map<string, EventRow[]>();
	const processes = new Map<string, { name: string; depth: number }>();
	for (const e of events) {
		const image = file(e.Image),
			cmd = e.CommandLine || "",
			host = e.Computer,
			user = e.User;
		if (image) {
			const parent =
				host && e.ParentProcessId
					? processes.get(JSON.stringify([host, e.ParentProcessId]))
					: undefined;
			const from = file(e.ParentImage) || parent?.name || "?";
			const depth = parent ? Math.min(parent.depth + 1, 8) : 0;
			const odd =
				/^(winword|excel|outlook|powerpnt)\.exe$/i.test(from) &&
				/^(powershell|pwsh|cmd|mshta|wscript)\.exe$/i.test(image);
			hit(
				0,
				host + " · " + "└─".repeat(depth) + from + " → " + image,
				(odd ? "⚠ Office → shell · " : "") +
					"PID " +
					(e.ParentProcessId || "?") +
					" → " +
					(e.ProcessId || "?"),
				[e],
				/^(powershell|pwsh)\.exe$/i.test(image)
					? "T1059.001"
					: odd
						? "T1059"
						: "",
				odd ? 2 : 0,
			);
			if (host && e.ProcessId)
				processes.set(JSON.stringify([host, e.ProcessId]), {
					name: image,
					depth,
				});
		}
		const enc = cmd.match(/(?:^|\s)-(?:enc|encodedcommand)\s+([a-z0-9+/=]+)/i);
		const flags = [
			enc ? "EncodedCommand" : "",
			/[\\/]temp[\\/]/i.test(cmd) ? "Temp" : "",
			/\s-windowstyle\s+hidden/i.test(cmd) ? "Hidden" : "",
		].filter(Boolean);
		if (flags.length)
			hit(1, image || host, flags.join(" + ") + " · " + cmd, [e]);
		if (
			/^(powershell|pwsh)(\.exe)?$/i.test(image) ||
			e.EventID === "4104" ||
			e.ScriptBlockText
		) {
			let detail = e.ScriptBlockText || cmd;
			if (enc)
				try {
					const bytes = Uint8Array.from(atob(enc[1]), (c) => c.charCodeAt(0));
					detail =
						"UTF-16LE · " +
						new TextDecoder("utf-16le", { fatal: true }).decode(bytes);
				} catch {
					detail = "⚠ Base64 / UTF-16LE";
				}
			hit(2, host, detail, [e], undefined, flags.length ? 1 : 0);
		}
		const lol = new Map([
			["mshta.exe", "005"],
			["rundll32.exe", "011"],
			["regsvr32.exe", "010"],
			["msiexec.exe", "007"],
		]).get(image.toLowerCase());
		if (lol && /https?:|[\\/]temp[\\/]|javascript:|[\\/]users[\\/]/i.test(cmd))
			hit(3, image, cmd, [e], "T1218." + lol);
		if (e.QueryName) {
			const label = e.QueryName.toLowerCase()
				.split(".")
				.reduce((a, b) => (a.length > b.length ? a : b));
			const counts = new Map<string, number>();
			for (const c of label) counts.set(c, (counts.get(c) || 0) + 1);
			let h = 0;
			for (const n of counts.values()) {
				const p = n / label.length;
				h -= p * Math.log2(p);
			}
			if (label.length >= 32 && h >= 3.5)
				hit(
					5,
					e.QueryName,
					"H = " + h.toFixed(2) + " bit · n = " + label.length,
					[e],
				);
		}
		if (
			e.EventID === "4624" &&
			e.LogonType === "10" &&
			e.SourceIp &&
			host &&
			e.SourceIp !== "-" &&
			!["127.0.0.1", "::1"].includes(e.SourceIp)
		)
			hit(7, e.SourceIp + " → " + host, "4624 · Type 10 · " + user, [e]);
		if (e.EventID === "4769" && /^(0x17|23)$/i.test(e.TicketEncryptionType))
			hit(9, user, "RC4 · " + e.ServiceName, [e]);
		const persistence = ["7045", "4697"].includes(e.EventID)
			? "T1543.003"
			: e.EventID === "4698"
				? "T1053.005"
				: /\\Run(Once)?\\/i.test(e.TargetObject)
					? "T1547.001"
					: "";
		if (persistence)
			hit(
				10,
				host,
				[e.EventID, e.ServiceName, e.TaskName, e.TargetObject]
					.filter(Boolean)
					.join(" · "),
				[e],
				persistence,
			);
		hit(
			13,
			e.utc,
			[host, user, e.EventID, image, e.DestinationIp, e.QueryName, e.BytesOut]
				.filter(Boolean)
				.join(" · "),
			[e],
			"",
			0,
		);
		for (const f of [
			"SourceIp",
			"DestinationIp",
			"QueryName",
			"SHA256",
			"Domain",
		])
			if (e[f] && iocs.has(e[f].toLowerCase()))
				hit(15, e[f], host + " · " + f, [e], "", 2);
		for (const [a, b] of [
			[user, host],
			[host, e.DestinationIp],
			[host, e.QueryName],
			[e.SourceIp, host],
		])
			if (a && b) {
				const edge = a + " → " + b;
				const list = graph.get(edge) || [];
				list.push(e);
				graph.set(edge, list);
			}
	}
	for (const [edge, rows] of graph)
		hit(16, edge, "× " + rows.length, rows, "", 0);
	function groups(rows: EventRow[], fields: string[]) {
		const m = new Map<string, EventRow[]>();
		for (const e of rows) {
			const values = fields.map((f) => e[f]?.toLowerCase());
			if (!values.every(Boolean)) continue;
			const k = JSON.stringify(values);
			const a = m.get(k) || [];
			a.push(e);
			m.set(k, a);
		}
		return m.values();
	}
	const images = events.filter((e) => e.Image);
	if (images.length >= 5)
		for (const rows of groups(images, ["Image"]))
			if (rows.length === 1)
				hit(6, rows[0].Image, "1 / " + images.length, rows, "", 0);
	for (const rows of groups(events, [
		"Computer",
		"DestinationIp",
		"DestinationPort",
	])) {
		if (rows.length < 5) continue;
		const gaps = rows.slice(1).map((e, i) => (ms(e) - ms(rows[i])) / 1000);
		const m = avg(gaps),
			cv = sd(gaps, m) / m;
		if (m > 0 && cv <= 0.15)
			hit(
				4,
				rows[0].Computer +
					" → " +
					rows[0].DestinationIp +
					":" +
					rows[0].DestinationPort,
				"n = " +
					rows.length +
					" · μ = " +
					m.toFixed(1) +
					" s · CV = " +
					(100 * cv).toFixed(1) +
					"%",
				rows,
			);
	}
	function windowed(
		i: number,
		rows: EventRow[],
		fields: string[],
		distinct: string,
		threshold: number,
	) {
		for (const g of groups(rows, fields)) {
			let start = 0,
				sum = 0;
			const counts = new Map<string, number>();
			const move = (o: EventRow, n: number) => {
				sum += n * (i === 12 ? Number(o.BytesOut) : 1);
				if (distinct) {
					const v = o[distinct].toLowerCase(),
						total = (counts.get(v) || 0) + n;
					if (total) counts.set(v, total);
					else counts.delete(v);
				}
			};
			for (let j = 0; j < g.length; j++) {
				move(g[j], 1);
				while (ms(g[j]) - ms(g[start]) > 600000) move(g[start++], -1);
				const v = distinct ? counts.size : sum;
				if (v >= threshold) {
					hit(
						i,
						fields.map((f) => g[j][f]).join(" · "),
						(distinct || (i === 12 ? "BytesOut" : "4625")) +
							" × " +
							v +
							" · " +
							(ms(g[j]) - ms(g[start])) / 1000 +
							" s",
						g.slice(start, j + 1),
					);
					start = j + 1;
					sum = 0;
					counts.clear();
				}
			}
		}
	}
	windowed(
		8,
		events.filter((e) => e.EventID === "4625"),
		["Computer", "User"],
		"",
		3,
	);
	windowed(
		9,
		events.filter((e) => e.EventID === "4769" && e.ServiceName),
		["User"],
		"ServiceName",
		4,
	);
	windowed(
		11,
		events.filter((e) => Number(e.DestinationPort) > 0),
		["Computer", "DestinationIp"],
		"DestinationPort",
		5,
	);
	const traffic = events.filter(
		(e) => e.BytesOut && Number.isFinite(+e.BytesOut) && +e.BytesOut >= 0,
	);
	windowed(12, traffic, ["Computer", "DestinationIp"], "", 52428800);
	for (const g of groups(traffic, ["Computer"])) {
		const base = g.filter((e) => e.Phase === "baseline");
		if (base.length < 5) continue;
		const values = base.map((x) => +x.BytesOut),
			m = avg(values),
			sigma = sd(values, m);
		for (const e of g)
			if (
				e.Phase !== "baseline" &&
				ms(e) > ms(base[base.length - 1]) &&
				+e.BytesOut > m &&
				+e.BytesOut >= 3 * m &&
				+e.BytesOut - m >= 3 * sigma
			)
				hit(
					14,
					e.Computer,
					"μ = " +
						m.toFixed(1) +
						" · σ = " +
						sigma.toFixed(1) +
						" · BytesOut = " +
						e.BytesOut,
					[e],
				);
	}
	return out;
}
