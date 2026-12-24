import { normalize } from "./intel";
import { readEvents, type EventRow, type Hit } from "./hunt";
import type { Trace } from "./dfir";
export type Observation = {
	source: string;
	ref: string;
	utc: string;
	label: string;
	host: string;
	user: string;
	values: string[];
	tech: string[];
	signals: string[];
};
export type Packet = { rows: Observation[]; demo: boolean };
export function submit(rows: Observation[], demo: boolean) {
	document.dispatchEvent(
		new CustomEvent<Packet>("soc-evidence", { detail: { rows, demo } }),
	);
}
export function observation(
	source: string,
	ref: string,
	label: string,
	values: string[],
	utc = "",
	host = "",
	user = "",
	tech: string[] = [],
	signals: string[] = [],
): Observation {
	const iocs = new Set<string>();
	for (const v of values) {
		const i = normalize(v);
		if (i) {
			iocs.add(i.value);
			if (i.kind === "URL") iocs.add(i.parent);
		}
	}
	const date =
		typeof utc === "string" && /(Z|[+-]\d\d:?\d\d)$/i.test(utc)
			? Date.parse(utc)
			: NaN;
	return {
		source,
		ref: String(ref).slice(0, 180),
		label: String(label).slice(0, 350),
		utc: Number.isFinite(date) ? new Date(date).toISOString() : "",
		host: String(host).slice(0, 128),
		user: String(user).slice(0, 128),
		values: [...iocs].sort(),
		tech: [
			...new Set(
				tech.filter(
					(x) => typeof x === "string" && /^T\d{4}(\.\d{3})?$/.test(x),
				),
			),
		],
		signals,
	};
}
export function mailEvidence(r: {
	indicators: { value: string }[];
	sha256: string;
	score: number;
	techniques: string[];
	identity?: { date?: unknown };
}) {
	const score = Math.min(100, Math.max(0, Number(r.score) || 0));
	return observation(
		"Mail",
		String(r.sha256 || "EML"),
		"Phishing Analyzer · " + score + "/100",
		r.indicators.map((x) => x.value),
		r.identity?.date instanceof Date
			? r.identity.date.toISOString()
			: String(r.identity?.date || ""),
		"",
		"",
		r.techniques || [],
		score >= 35 ? ["mail"] : [],
	);
}
const fields =
	/^(url|domain|SourceIp|DestinationIp|ipaddress|sha1|sha256|md5|queryname|remoteip|cve|ip|dns|hash|RemoteUrl|ioc|indicator|value|src_ip|dst_ip|FileHash|DestinationHostname)$/i;
function extract(row: Record<string, string>) {
	return Object.entries(row)
		.filter(([k]) => fields.test(k))
		.map(([, v]) => v);
}
export function logs(rows: EventRow[], name: string, hits: Hit[] = []) {
	const byId = new Map<string, Set<string>>();
	for (const h of hits)
		if (h.tech && h.level > 0)
			for (const id of h.ids) {
				const list = byId.get(id) || new Set<string>();
				list.add(h.tech);
				byId.set(id, list);
			}
	return rows.map((r) => {
		const tech = [...(byId.get(r.row) || [])],
			signals: string[] = [];
		const image = (r.Image || "").split(/[\\/]/).pop() || "";
		if (/^(powershell|pwsh)(\.exe)?$/i.test(image)) {
			tech.push("T1059.001");
			if (
				/(?:^|[\\/])(winword|excel|outlook|powerpnt)\.exe$/i.test(
					r.ParentImage || "",
				)
			)
				signals.push("office");
		}
		if (r.EventID === "4625") signals.push("failed");
		if (r.EventID === "4624" && r.LogonType === "10") {
			signals.push("rdp");
			tech.push("T1021.001");
		}
		const src = r.QueryName
			? "DNS"
			: r.EventID?.startsWith("462")
				? "Auth"
				: image
					? "EDR"
					: r.DestinationIp
						? "Network"
						: "Log";
		return observation(
			src,
			name + " #" + r.row,
			[
				r.EventID,
				r.ParentImage,
				image,
				r.Action,
				r.EventType,
				r.DestinationPort,
			]
				.filter(Boolean)
				.join(" · ") || src,
			extract(r),
			r.utc,
			r.Computer,
			r.User,
			tech,
			signals,
		);
	});
}
export function traces(
	rows: (Trace & { source: number })[],
	files: { hash: string }[],
) {
	const events = rows.map((r) => {
		const values = [...extract(r.fields), r.subject];
		if (r.kind.startsWith("PCAP"))
			for (const end of r.subject.split(" → "))
				values.push(end.replace(/^(\d+(?:\.\d+){3}):\d+$/, "$1"));
		return observation(
			"DFIR",
			String(r.source + 1) +
				" · " +
				r.ref +
				" · " +
				(files[r.source]?.hash || ""),
			r.kind + " · " + (normalize(r.subject)?.value || r.subject),
			values,
			r.utc,
			r.fields.Computer || "",
			r.fields.User || "",
		);
	});
	for (const i of new Set(rows.map((r) => r.source))) {
		const hash = files[i]?.hash;
		if (hash)
			events.push(observation("DFIR", "File #" + (i + 1), "SHA256", [hash]));
	}
	return events;
}
export function parseText(text: string, name: string) {
	if (!text.trim() || text.length > 5000000) throw Error("1 B – 5 MB");
	if (text.trim().startsWith("{")) {
		let data;
		try {
			data = JSON.parse(text);
		} catch {
			return logs(readEvents(text), name);
		}
		if (Array.isArray(data.events))
			return logs(data.events, name, data.findings || []);
		if (Array.isArray(data.rows) && Array.isArray(data.files))
			return traces(data.rows, data.files);
		if (Array.isArray(data.indicators)) {
			if (data.sha256) return [mailEvidence(data)];
			return data.indicators.map((x: { value: string }) =>
				observation("Intel", name, "IOC", [x.value]),
			);
		}
		return logs(readEvents(JSON.stringify([data])), name);
	}
	if (!text.includes(",") && !text.trim().startsWith("[")) {
		const rows = text
			.trim()
			.split(/\s+/)
			.map((s, i) => observation("IOC", name + " #" + (i + 1), "IOC", [s]));
		if (rows.some((r) => !r.values.length)) throw Error("IOC");
		return rows;
	}
	return logs(readEvents(text), name);
}
export function assess(rows: Observation[], tr: boolean) {
	const t = (a: string, b: string) => (tr ? a : b);
	const map = new Map<string, number[]>();
	rows.forEach((r, i) => {
		for (const x of [
			...r.values,
			...(r.host ? ["Host · " + r.host.toLowerCase()] : []),
			...(r.user ? ["User · " + r.user.toLowerCase()] : []),
		]) {
			const ids = map.get(x) || [];
			ids.push(i);
			map.set(x, ids);
		}
	});
	const links = [...map]
		.map(([key, ids]) => ({
			key,
			ids,
			sources: [...new Set(ids.map((i) => rows[i].source))],
		}))
		.sort(
			(a, b) =>
				b.sources.length - a.sources.length || b.ids.length - a.ids.length,
		);
	const reasons: {
		points: number;
		title: string;
		action: string;
		ids: number[];
	}[] = [];
	function flag(points: number, title: string, action: string, ids: number[]) {
		if (ids.length)
			reasons.push({ points, title, action, ids: [...new Set(ids)] });
	}
	const ids = (signal: string) =>
		rows.flatMap((r, i) => (r.signals.includes(signal) ? [i] : []));
	flag(
		20,
		t("Mail puanı ≥ 35", "Mail score ≥ 35"),
		t(
			"Göndereni ayrı kanaldan ve iletiyi posta geçidinden doğrula.",
			"Verify the sender independently and check gateway logs.",
		),
		ids("mail"),
	);
	flag(
		35,
		t("Office alt süreci PowerShell", "PowerShell child of Office"),
		t(
			"Üst süreç, imza ve betik günlüklerini incele. Yetkili makroları ayır.",
			"Inspect parent, signature and script logs. Check approved macros.",
		),
		ids("office"),
	);
	const shared = links.filter(
		(l) =>
			l.sources.includes("Mail") &&
			l.sources.some((s) => ["EDR", "Network", "DNS", "DFIR"].includes(s)),
	);
	flag(
		25,
		t("Mail dosya özeti ikinci kaynakta", "Mail hash in second source"),
		t(
			"Aynı dosya içeriği çalıştırma kanıtı değildir. Süreç ve karantina kayıtlarını kontrol et.",
			"Matching bytes do not prove execution. Verify process and quarantine logs.",
		),
		shared
			.filter((l) => /^(SHA|MD5)/.test(normalize(l.key)?.kind || ""))
			.flatMap((l) => l.ids),
	);
	flag(
		10,
		t("Mail alan adı veya IP eşleşmesi", "Mail domain or IP overlap"),
		t(
			"DNS kaydı tıklama kanıtı değildir. Proxy ve yönlendirme kayıtlarını karşılaştır.",
			"DNS alone does not prove a click. Compare proxy and redirect logs.",
		),
		shared
			.filter((l) => /^(DNS|IPv)/.test(normalize(l.key)?.kind || ""))
			.flatMap((l) => l.ids),
	);
	const attempts = new Map<string, number[]>(),
		sequence: number[] = [];
	rows.forEach((r, i) => {
		if (!r.user || !r.host || !r.utc || r.source !== "Auth") return;
		const key = JSON.stringify([r.user, r.host]).toLowerCase();
		const prior = attempts.get(key) || [];
		if (r.signals.includes("failed")) {
			if (!prior.length || rows[prior[prior.length - 1]].utc !== r.utc)
				prior.push(i);
			attempts.set(key, prior);
		}
		if (r.signals.includes("rdp")) {
			const last = prior.slice(-3);
			if (
				last.length === 3 &&
				Date.parse(r.utc) - Date.parse(rows[last[0]].utc) <= 600000 &&
				rows[last[2]].utc < r.utc
			)
				sequence.push(...last, i);
			attempts.delete(key);
		}
	});
	flag(
		45,
		t(
			"10 dakikada üç başarısız giriş ve ardından RDP",
			"Three failures then RDP within 10 minutes",
		),
		t(
			"Aynı hesap ve cihazın IP adreslerini, VPN ve MFA kayıtlarını karşılaştır.",
			"Verify IPs, VPN and MFA for the same account and device.",
		),
		sequence,
	);
	const techniques = new Map<string, Set<number>>();
	function add(id: string, i: number) {
		const set = techniques.get(id) || new Set<number>();
		set.add(i);
		techniques.set(id, set);
	}
	rows.forEach((r, i) => r.tech.forEach((id) => add(id, i)));
	for (const i of sequence)
		if (rows[i].signals.includes("failed")) add("T1110", i);
	return {
		links,
		reasons,
		techniques: [...techniques].map(([id, set]) => ({ id, ids: [...set] })),
		score: Math.min(
			100,
			reasons.reduce((s, r) => s + r.points, 0),
		),
	};
}
export function exampleCase(index: number, tr: boolean) {
	const t = (a: string, b: string) => (tr ? a : b);
	const stamp = (n: number) =>
		new Date(Date.UTC(2026, 0, 12, 9, n)).toISOString();
	const domain = "login.example.org",
		ip = "203.0.113.8",
		hash = "a".repeat(64);
	const log = (n: number, o: Record<string, string>) => ({
		Timestamp: stamp(n),
		Computer: "LAB-07",
		User: "ada",
		...o,
	});
	if (index === 1)
		return {
			title: "IR-002 · RDP",
			guide: t(
				"4625 hatalarını ve 4624 tip 10 oturumunu sırayla aç. Aynı kullanıcı ve cihaz üzerindeki zaman aralığını doğrula. VPN çıkışı ortak olabilir.",
				"Follow 4625 failures and 4624 type 10 on the same host and account. A VPN exit may be shared.",
			),
			rows: logs(
				readEvents(
					JSON.stringify(
						[1, 3, 6, 8].map((n) =>
							log(n, {
								EventID: n === 8 ? "4624" : "4625",
								LogonType: "10",
								SourceIp: "192.0.2.3",
							}),
						),
					),
				),
				"security.csv",
			),
		};
	if (index === 2)
		return {
			title: "IR-003 · DNS",
			guide: t(
				"Mail ile DNS aynı alan adını içeriyor. Güvenlik tarayıcısı da sorgulamış olabilir. Kullanıcı tıklamasını doğrulamak için proxy kaydını iste.",
				"Mail and DNS share a domain. A scanner may have resolved it. Request proxy evidence before assuming a click.",
			),
			rows: [
				observation("Mail", "demo.eml", "Newsletter", [domain], stamp(0)),
				...logs(
					readEvents(JSON.stringify([log(3, { QueryName: domain })])),
					"dns.csv",
				),
			],
		};
	return {
		title: "IR-001 · Invoice",
		guide: t(
			"Alan adını seçerek mail ile DNS’i bağla. SHA256 üzerinden diskteki eki bul. Office → PowerShell sürecinin zamanını incele. İşlemle dosya arasındaki nedensellik henüz kanıtlanmadı.",
			"Select the domain to link mail to DNS. Pivot on SHA256 to the disk copy. Check the Office → PowerShell event. Causation is unproven.",
		),
		rows: [
			observation(
				"Mail",
				"invoice.eml",
				"Invoice · 82/100",
				["https://" + domain + "/invoice", hash],
				stamp(0),
				"",
				"",
				["T1566.001", "T1566.002"],
				["mail"],
			),
			...logs(
				readEvents(
					JSON.stringify([
						log(1, { QueryName: domain, DestinationIp: ip }),
						log(3, { ParentImage: "WINWORD.EXE", Image: "powershell.exe" }),
						log(4, { DestinationIp: ip, DestinationPort: "443" }),
					]),
				),
				"lab.csv",
			),
			observation(
				"DFIR",
				"MFT #52",
				"Invoice.docm",
				[hash],
				stamp(2),
				"LAB-07",
			),
		],
	};
}
