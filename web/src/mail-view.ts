import { reputation } from "./reputation";
import type { analyze } from "./mail";
type Report = Awaited<ReturnType<typeof analyze>>;
const el = (id: string) => document.getElementById(id)!;
const file = el("eml") as HTMLInputElement;
const source = el("source") as HTMLTextAreaElement;
const tr = document.documentElement.lang === "tr";
const t = (a: string, b: string) => (tr ? a : b);
import { example, lessons } from "./mail-samples";
const rule = el("mailRule") as HTMLTextAreaElement;
const labRule =
	'rule Lab_Marker {\n strings:\n  $a = "TRAINING_MARKER_42"\n condition:\n  $a\n}';
const write = (id: string, text: string) => (el(id).textContent = text);
const reports: { name: string; result?: Report; error?: string }[] = [];
let worker: Worker | undefined,
	version = 0,
	report: Report | undefined,
	timer = 0;
const clean = (s: string) =>
	s.replace(
		/[\u202a-\u202e\u2066-\u2069]/g,
		(c) => "[U+" + c.charCodeAt(0).toString(16) + "]",
	);
let closeTransfer = () => {};
function reset() {
	closeTransfer();
	write("transferStatus", "");
	version++;
	worker?.terminate();
	clearTimeout(timer);
	report = undefined;
	reputation([]);
	reports.length = 0;
	el("report").hidden = el("batch").hidden = true;
	for (const k of [
		"routeInfo",
		"network",
		"shared",
		"authCards",
		"paper",
		"progress",
		"sections",
		"action",
		"scope",
		"verdict",
		"nodes",
		"nodeInfo",
		"path",
		"queue",
		"summary",
		"score",
		"explain",
		"note",
	])
		write(k, "");
	document.querySelector(".metrics")!.replaceChildren();
}
function clear() {
	reset();
	file.value = source.value = rule.value = "";
	write("lesson", "");
	el("mailRule").parentElement!.parentElement!.removeAttribute("open");
}
el("chooseMail").onclick = () => file.click();
el("pasteMail").onclick = () => source.focus();
el("trainMail").onclick = () =>
	el("lessons").scrollIntoView({ block: "center" });
el("wipe").onclick = clear;
addEventListener("pagehide", clear);
file.onchange = () => {
	reset();
	source.value = "";
	write("lesson", "");
	el("inspect").scrollIntoView({ block: "center" });
	write(
		"progress",
		Array.from(file.files || [])
			.map((f) => clean(f.name))
			.join(" · "),
	);
};
source.oninput = () => {
	reset();
	file.value = "";
	write("lesson", "");
};
rule.oninput = reset;
el("mail").ondragover = (e) => e.preventDefault();
el("mail").ondrop = (e) => {
	e.preventDefault();
	if (e.dataTransfer?.files.length) {
		file.files = e.dataTransfer.files;
		file.dispatchEvent(new Event("change"));
	}
};
el("loadRule").onclick = () => {
	reset();
	rule.value = labRule;
};
function load(i: number) {
	clear();
	source.value = example(i);
	write("lesson", lessons[i][tr ? 3 : 4]);
	if (i === 6) {
		rule.value = labRule;
		rule.parentElement!.parentElement!.setAttribute("open", "");
	}
}
lessons.forEach((l, i) => {
	const b = document.createElement("button");
	b.textContent = l[0] + "  " + l[tr ? 1 : 2];
	b.onclick = () => {
		load(i);
		start();
	};
	el("lessons").append(b);
});
el("example").onclick = () => load(1);
function show(r: Report) {
	closeTransfer();
	write(
		"transferStatus",
		t(
			"Intel’e yalnızca göstergeler aktarılır. URL sorguları ve kullanıcı bilgileri çıkarılır.",
			"Only indicators transfer to Intel. URL queries and credentials are removed.",
		),
	);
	report = r;
	reputation(r.indicators.map((x) => x.value));
	for (const id of ["sections", "nodes", "path", "nodeInfo"]) write(id, "");
	document.querySelector(".metrics")!.replaceChildren();
	el("report").hidden = false;
	write("score", String(r.score));
	el("score").style.setProperty("--rating", r.score + "%");
	el("score").style.setProperty(
		"--tone",
		r.score >= 35 ? "#ff9389" : r.score ? "#ffce87" : "#79edcf",
	);
	el("authCards").replaceChildren();
	for (const name of ["spf", "dkim", "dmarc", "arc"]) {
		const results = [
			...new Set(
				r.auth
					.flatMap((x) => x.results)
					.filter((x) => x.startsWith(name + "="))
					.map((x) => x.split("=")[1]),
			),
		];
		const card = document.createElement("div");
		card.textContent =
			name.toUpperCase() +
			" · " +
			(results.join(" / ") || t("Bilinmiyor", "Unknown"));
		card.style.color = results.some((x) => /fail|error/.test(x))
			? "#ffaf9d"
			: results.length === 1 && results[0] === "pass"
				? "#9df2d4"
				: "#d3d8ef";
		el("authCards").append(card);
	}
	write("verdict", r.verdict);
	write("action", r.action);
	write("scope", r.format + " · " + r.scope + " · " + r.limits);
	write("summary", clean(r.summary));
	write(
		"explain",
		t(
			"Her farklı bulgu için 12 veya 35 puan. Üst sınır 100, yüksek öncelik eşiği 35. Olasılık değildir.",
			"12 or 35 per distinct finding. Capped at 100. Priority threshold 35. Not a probability.",
		) +
			" " +
			r.signals.map(([s, n]) => s + " +" + n).join(" · "),
	);
	write("note", el("lesson").textContent || "");
	for (const [i, h] of r.route.entries()) {
		const b = document.createElement("button");
		const previous = r.route[i - 1]?.utc;
		const elapsed =
			previous && h.utc
				? (Date.parse(h.utc) - Date.parse(previous)) / 1000
				: null;
		b.textContent = clean(
			"#" +
				h.hop +
				"   " +
				(h.from || "?") +
				" → " +
				(h.by || "?") +
				"   " +
				(elapsed === null ? "" : (elapsed < 0 ? "⚠ " : "+") + elapsed + " s"),
		);
		b.onclick = () => write("routeInfo", clean(h.raw));
		el("path").append(b);
	}
	write(
		"routeInfo",
		r.route.length
			? clean(r.route[0].raw)
			: t("Received başlığı yok.", "No Received headers."),
	);
	const edges = new Map<string, string[]>();
	for (const x of r.indicators) {
		const key = x.type + " · " + x.value;
		const vals = edges.get(key) || [];
		vals.push(x.detail);
		edges.set(key, vals);
	}
	for (const [k, a] of [...edges].slice(0, 60)) {
		const b = document.createElement("button");
		b.textContent = clean(k);
		b.onclick = () => {
			const key = k.slice(k.indexOf(" · ") + 3);
			const related = r.links.filter((l) => l.host === key || l.target === key);
			write(
				"nodeInfo",
				clean(
					[
						k,
						...a,
						...related.map((l) => l.type + " → " + l.host + " → " + l.target),
					].join("\n"),
				),
			);
		};
		el("nodes").append(b);
	}
	graph(r, [...edges.keys()].slice(0, 60));
	if (!edges.size) write("nodeInfo", t("Gösterge yok", "No indicators"));
	else (el("nodes").firstChild as HTMLButtonElement)?.click();
	const section = (title: string, rows: string[], open = false) => {
		const d = document.createElement("details");
		d.open = open;
		const h = document.createElement("summary");
		h.textContent = title;
		d.append(h);
		for (const row of rows.length ? rows : [t("Kayıt yok", "No records")]) {
			const p = document.createElement("pre");
			p.textContent = row.replace(
				/[\u202a-\u202e\u2066-\u2069]/g,
				(c) => "[U+" + c.charCodeAt(0).toString(16) + "]",
			);
			d.append(p);
		}
		el("sections").append(d);
	};
	const findings = t("Bulgular", "Findings"),
		links = t("Bağlantılar ve kaynaklar", "Links and resources"),
		files = t("Ekler", "Attachments"),
		route = t("İletim sırası · ilk → son", "Route · first → last");
	for (const [title, n] of [
		[findings, r.findings.length],
		[links, r.links.length],
		[files, r.files.length],
		["Received", r.route.length],
	]) {
		const p = document.createElement("div");
		p.textContent = n + " · " + title;
		document.querySelector(".metrics")!.append(p);
	}
	const fmt = (obj: object) =>
		Object.entries(obj)
			.filter(([, v]) => v != null)
			.map(
				([k, v]) =>
					k + " · " + (typeof v === "string" ? v : JSON.stringify(v, null, 2)),
			)
			.join("\n");
	section(t("Müdahale adımları", "Response steps"), r.actions, true);
	section(t("Yanlış alarm kontrolü", "False positive checks"), r.caveats, true);
	section(
		"MITRE ATT&CK · " + t("inceleme adayları", "candidate mappings"),
		r.techniques.map(
			(k) =>
				k +
				(k.endsWith("1")
					? " · Spearphishing Attachment"
					: " · Spearphishing Link"),
		),
		true,
	);
	section("MIME · " + t("içerik özeti", "content summary"), [fmt(r.mime)]);
	section(
		findings,
		r.findings
			.sort((a, b) => b.level - a.level)
			.map(
				(x) =>
					(x.level === 2 ? t("Yüksek", "High") : t("İncele", "Review")) +
					" — " +
					x.reason +
					"\n" +
					x.evidence,
			),
		true,
	);
	section(
		t("İleti kimliği", "Identity"),
		[
			fmt({
				generatedUTC: r.generatedUTC,
				sha256: r.sha256,
				bytes: r.bytes,
				...r.identity,
			}),
		],
		true,
	);
	section("SPF / DKIM / DMARC / ARC", r.auth.map(fmt), true);
	section(route, r.route.map(fmt));
	section(links, r.links.map(fmt));
	section(files, r.files.map(fmt));
	section(
		t("Tüm başlıklar", "All headers"),
		r.headers.map((h) => h.originalKey + ": " + h.value),
	);
	section(t("İleti metni", "Message text"), [r.text].filter(Boolean));
	section("HTML · " + t("kaynak", "source"), [r.html].filter(Boolean));
	el("verdict").focus({ preventScroll: true });
	el("report").scrollIntoView({ block: "start" });
}

function start() {
	reset();
	const ticket = version,
		items = Array.from(file.files || []);
	const input = items.length ? items : [new File([source.value], "pasted.eml")];
	const fail = () => {
		if (ticket === version)
			write(
				"progress",
				t(
					"Analiz tamamlanamadı. Geçerli EML, MSG veya başlık ve varsa YARA kuralını kontrol et.",
					"Analysis failed. Check EML, MSG, headers and optional YARA rule.",
				),
			);
	};
	if (
		input.length > 20 ||
		input.reduce((n, f) => n + f.size, 0) > 26214400 ||
		rule.value.length > 50000
	) {
		write("progress", "20 × 10 MiB · Σ ≤ 25 MiB · YARA ≤ 50 KB");
		return;
	}
	async function next(i: number) {
		if (ticket !== version) return;
		if (i === input.length) {
			const good = reports.filter((x) => x.result);
			const shared = new Map<string, Set<number>>();
			good.forEach(({ result }, i) => {
				for (const x of result!.indicators) {
					const k = x.type + " · " + x.value;
					const set = shared.get(k) || new Set<number>();
					set.add(i);
					shared.set(k, set);
				}
			});
			const common = [...shared]
				.filter(([, ids]) => ids.size > 1)
				.sort((a, b) => b[1].size - a[1].size);
			if (common.length)
				write(
					"shared",
					t("Birden fazla iletide görülen göstergeler", "Shared indicators") +
						"\n" +
						common
							.slice(0, 20)
							.map(([k, set]) => set.size + " × " + clean(k))
							.join("\n"),
				);
			if (!good.length) fail();
			else {
				write(
					"progress",
					good.length +
						" / " +
						reports.length +
						t(" ileti analiz edildi.", " messages analyzed."),
				);
				show(good.sort((a, b) => b.result!.score - a.result!.score)[0].result!);
			}
			return;
		}
		const f = input[i];
		write(
			"progress",
			t("İnceleniyor ", "Analyzing ") + (i + 1) + " / " + input.length,
		);
		let done = false;
		const finish = (r?: Report) => {
			if (ticket !== version || done) return;
			done = true;
			worker?.terminate();
			clearTimeout(timer);
			reports.push({
				name: f.name,
				result: r,
				error: r ? undefined : "Unparsed / unsupported / limit",
			});
			el("batch").hidden = false;
			const b = document.createElement("button");
			b.textContent = clean(
				(r ? r.score + "/100" : "⚠") +
					" · " +
					f.name +
					" · " +
					(r?.identity.subject || (!r ? t("Okunamadı", "Failed") : "")),
			);
			b.disabled = !r;
			if (r) b.onclick = () => show(r);
			el("queue").append(b);
			next(i + 1);
		};
		try {
			if (!f.size || f.size > 10485760 || !/[.](eml|msg)$/i.test(f.name))
				return finish();
			const raw = await f.arrayBuffer();
			if (ticket !== version) return;
			worker = new Worker(new URL("./mail.worker.ts", import.meta.url), {
				type: "module",
			});
			timer = window.setTimeout(() => finish(), 25000);
			worker.onerror = () => finish();
			worker.onmessage = (e) => finish(e.data || undefined);
			worker.postMessage({ raw, tr, rule: rule.value }, [raw]);
		} catch {
			finish();
		}
	}
	next(0);
}
el("inspect").onclick = start;
function save(name: string, body: string) {
	const a = document.createElement("a");
	a.href = URL.createObjectURL(
		new Blob([body], { type: "text/plain;charset=utf-8" }),
	);
	a.download = name;
	a.click();
	setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
el("json").onclick = () => {
	if (report)
		save(
			"mail-" + report.sha256.slice(0, 12) + ".json",
			JSON.stringify(report, null, 2),
		);
};
el("all").onclick = () =>
	save("mail-batch.json", JSON.stringify(reports, null, 2));
el("csv").onclick = () => {
	if (report)
		save(
			"ioc.csv",
			"\ufefftype,value,detail\r\n" +
				report.indicators
					.map((x) =>
						[x.type, x.value, x.detail]
							.map(
								(v) =>
									'"' +
									(/^[\s=+@-]/.test(v) ? "'" : "") +
									v.replaceAll('"', '""') +
									'"',
							)
							.join(","),
					)
					.join("\r\n"),
		);
};
function graph(r: Report, keys: string[]) {
	const box = el("network");
	box.replaceChildren();
	if (!keys.length) return;
	const ns = "http://www.w3.org/2000/svg";
	function node(
		tag: string,
		parent: Element,
		attrs: Record<string, string | number>,
		text = "",
	) {
		const e = document.createElementNS(ns, tag);
		for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
		e.textContent = clean(text);
		parent.append(e);
		return e;
	}
	const picks = keys
		.map((k, i) => ({ i, k }))
		.sort(
			(a, b) =>
				Number(a.k.startsWith("domain")) - Number(b.k.startsWith("domain")),
		)
		.slice(0, 7);
	const height = Math.max(166, 48 * picks.length + 16),
		mid = height / 2;
	const svg = node("svg", box, { viewBox: "0 0 640 " + height });
	node("rect", svg, {
		x: 12,
		y: mid - 31,
		width: 190,
		height: 62,
		rx: 12,
		fill: "#233a59",
		stroke: "#73d4c3",
	});
	node(
		"text",
		svg,
		{ x: 25, y: mid - 4, fill: "#8ef1db", "font-size": 12 },
		"MAIL · " + r.sha256.slice(0, 10),
	);
	node(
		"text",
		svg,
		{ x: 25, y: mid + 16, fill: "#fff", "font-size": 12 },
		(r.identity.from?.address || "?").slice(0, 23),
	);
	picks.forEach(({ i, k }, j) => {
		const y = ((j + 0.5) * height) / picks.length;
		node("path", svg, {
			d: "M202 " + mid + " C 268 " + mid + " 254 " + y + " 322 " + y,
			fill: "none",
			stroke: "#658ba9",
			"stroke-width": 1.6,
		});
		const group = node("g", svg, {
			role: "button",
			tabindex: 0,
			"aria-label": k,
		});
		node("rect", group, {
			x: 322,
			y: y - 17,
			width: 304,
			height: 34,
			rx: 9,
			fill: "#1d3051",
			stroke: "#375272",
		});
		node(
			"text",
			group,
			{ x: 332, y: y + 4, fill: "#dbebff", "font-size": 12 },
			k.length > 40 ? k.slice(0, 39) + "…" : k,
		);
		const choose = () => {
			(el("nodes").children[i] as HTMLButtonElement).click();
			el("nodeInfo").scrollIntoView({ block: "nearest" });
		};
		group.addEventListener("click", choose);
		group.addEventListener("keydown", (e) => {
			if ((e as KeyboardEvent).key === "Enter") choose();
		});
	});
}
function printReport() {
	const paper = el("paper");
	paper.replaceChildren();
	if (!report) return;
	const r = report;
	function part(heading: string, lines: string[]) {
		const h = document.createElement("h3");
		h.textContent = heading;
		paper.append(h);
		for (const line of lines.length ? lines : ["—"]) {
			const p = document.createElement("p");
			p.textContent = clean(line);
			paper.append(p);
		}
	}
	const title = document.createElement("h2");
	title.textContent = "PHISHING ANALYZER PRO    /    SOC";
	paper.append(title);
	part(r.verdict, [
		r.summary,
		r.generatedUTC,
		r.identity.subject || "",
		r.identity.messageId || "",
		r.sha256,
		r.limits,
	]);
	part(t("Bulgular ve puanlama", "Evidence and scoring"), [
		el("explain").textContent || "",
		...r.findings.map((f) => f.reason + " · " + f.evidence),
	]);
	part(
		"SPF / DKIM / DMARC / ARC",
		r.auth.map((x) => x.raw),
	);
	part(
		t("Rota", "Route"),
		r.route.map((x) => x.raw),
	);
	part(
		t("Ekler", "Attachments"),
		r.files.map((f) =>
			[f.filename, f.signature, f.sha256, f.qr, f.yara?.join(", ")]
				.filter(Boolean)
				.join(" · "),
		),
	);
	part(
		"IOC · " + Math.min(100, r.indicators.length) + " / " + r.indicators.length,
		r.indicators.slice(0, 100).map((x) => x.type + " · " + x.value),
	);
	part(
		t(
			"ATT&CK adayları ve yanlış alarm kontrolü",
			"ATT&CK candidates and false positives",
		),
		[...r.techniques, ...r.caveats],
	);
	part(t("Önerilen müdahale", "Response"), r.actions);
	paper.hidden = false;
}
window.addEventListener("beforeprint", printReport);
window.addEventListener("afterprint", () => {
	el("paper").hidden = true;
	write("paper", "");
});
el("pdf").onclick = () => {
	printReport();
	window.print();
};

el("toIntel").onclick = () => sendMail(false);
el("toIntel-soc").onclick = () => sendMail(true);
function sendMail(soc: boolean) {
	if (!report) return;
	closeTransfer();
	const r = report;
	const items = r.indicators.flatMap((x) => {
		let value = x.value;
		if (x.type === "URL") {
			try {
				const u = new URL(value);
				if (!["http:", "https:"].includes(u.protocol)) return [];
				value = u.origin + u.pathname;
			} catch {
				return [];
			}
		}
		return [{ value, source: "Mail · " + r.sha256.slice(0, 12), ref: x.type }];
	});
	if (!items.length && !soc) {
		write(
			"transferStatus",
			t("Aktarılabilir gösterge yok.", "No transferable indicators."),
		);
		return;
	}
	const id = (soc ? "incident-" : "intel-") + crypto.randomUUID();
	const channel = new BroadcastChannel(id);
	const sample = !!el("lesson").textContent;
	const timeout = setTimeout(() => {
		channel.close();
		write(
			"transferStatus",
			t(
				"Aktarım tamamlanmadı. Açılır pencere ayarını kontrol et veya JSON dosyasını Intel’e aktar.",
				"Transfer timed out. Check popup settings or import JSON in Intel.",
			),
		);
	}, 30000);
	closeTransfer = () => {
		clearTimeout(timeout);
		channel.close();
	};
	channel.onmessage = ({ data }) => {
		if (data === "ready")
			channel.postMessage({
				items,
				sample,
				mail: soc
					? {
							identity: { date: r.identity.date },
							sha256: r.sha256,
							score: r.score,
							techniques: r.techniques,
						}
					: undefined,
			});
		if (data === "received") {
			closeTransfer();
			write(
				"transferStatus",
				soc
					? "SOC Investigation ✓"
					: t("Intel sekmesine aktarıldı.", "Transferred to Intel."),
			);
		}
	};
	write(
		"transferStatus",
		soc
			? "SOC Investigation …"
			: t("Intel sekmesi açılıyor…", "Opening Intel…"),
	);
	window.open("../workspace/#" + id, "_blank", "noopener,noreferrer");
}
