import { submit, observation } from "./investigation";
import { reputation } from "../reputation";
import {
	group,
	normalize,
	providers,
	rowsFromText,
	type Evidence,
	type Transfer,
} from "./intel";
import kev from "./kev.json";
import epss from "./epss.json";
type Row = ReturnType<typeof group>["rows"][number];
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (id: string) => document.getElementById(id)!;
const input = (id: string) => el(id) as HTMLInputElement;
const set = (id: string, v: string) => (el(id).textContent = v);
const button = (parent: string, label: string, fn: () => void) => {
	const b = document.createElement("button");
	b.textContent = label;
	b.onclick = fn;
	el(parent).append(b);
	return b;
};
const safe = (x: string) => x.replace(/[\u202a-\u202e\u2066-\u2069]/g, "�");
const scores = epss.entries as Record<string, number[]>;
const pct = (n: number) => (n * 100).toFixed(2) + "%";
const catalog = new Map(kev.items.map((a) => [a[0], a]));
const score = (id: string) =>
	scores[id]
		? "EPSS " +
			pct(scores[id][0]) +
			" · " +
			t("Yüzdelik", "Percentile") +
			" " +
			pct(scores[id][1])
		: "EPSS —";
const hash = "a".repeat(64);
const examples = [
	[
		t("01 · Oltalama", "01 · Phishing"),
		t(
			"Maildeki URL’nin alan adı DNS kaydında da var. İki kaynak aynı alanı destekliyor. Bu, kullanıcının bağlantıyı açtığını kanıtlamaz.",
			"The URL host also appears in DNS. Two sources agree, but that does not prove the user clicked.",
		),
	],
	[
		t("02 · Ağ trafiği", "02 · Network"),
		t(
			"203.0.113.8 örnek adresi hem ağ hem EDR verisinde var. Threat Hunting’e aktararak örnek günlükteki altı eşleşmeyi incele. Özel ağ adresleri dışarı gönderilmez.",
			"203.0.113.8 appears in network and EDR data. Pass it to Hunting to review six sample events. Private IPs stay local.",
		),
	],
	[
		t("03 · Ek ve dosya", "03 · Attachment"),
		t(
			"Aynı sentetik SHA-256 hem ek hem disk kaydında. Referans listesi de eşleşiyor. Dosyanın çalıştırıldığını süreç günlüklerinden doğrula.",
			"The same synthetic SHA-256 appears on disk, in mail and in the reference list. Verify execution with process logs.",
		),
	],
	[
		t("04 · Güvenlik açığı", "04 · Vulnerability"),
		t(
			"CVE-2021-44228 için KEV ve EPSS verisini incele. Bir CVE eşleşmesi tek başına ürünün sende kurulu olduğunu göstermez.",
			"Review KEV and EPSS for CVE-2021-44228. A match alone does not establish exposure.",
		),
	],
];
const fixtures = [
	[
		["Mail", "hxxps://login[.]example[.]org/account?ref=demo"],
		["DNS", "login.example.org"],
		["Proxy", "192.0.2.8"],
	],
	[
		["EDR", "203.0.113.8"],
		["Firewall", "203.0.113.8"],
		["EDR", "10.1.2.3"],
		["DNS", "2001:db8::4"],
	],
	[
		["Mail", hash],
		["Disk", hash],
		["Disk", "b".repeat(64)],
	],
	[
		["Inventory", "CVE-2021-44228"],
		["Advisory", "CVE-2021-44228"],
	],
];
export function setupIntel(
	tab: (id: string) => void,
	save: (name: string, content: string) => void,
) {
	let live: Evidence[] = [],
		demo: Evidence[] = [],
		sample = false,
		feed = new Set<string>(),
		sampleFeed = new Set<string>(),
		feedName = "",
		generation = 0,
		sorted = false;
	let rows: Row[] = [],
		visible: Row[] = [],
		limit = 50,
		selected = "",
		reject = 0;
	const current = () => (sample ? sampleFeed : feed);
	const matches = (r: Row) => current().has(r.value);
	const reason = (r: Row) =>
		[
			matches(r) ? t("Referans eşleşmesi", "Feed match") : "",
			catalog.has(r.value) ? "KEV" : "",
			r.sources.size > 1 ? t("Ortak", "Shared") : "",
		]
			.filter(Boolean)
			.join(" · ");
	const status = (s: string) => set("ti-state", s);
	function linkVic(id: string) {
		document.dispatchEvent(new CustomEvent("open-vic", { detail: id }));
	}
	function catalogView() {
		const query = input("kev").value.trim().toLowerCase();
		const found = kev.items.filter((a) =>
			a.join(" ").toLowerCase().includes(query),
		);
		if (sorted)
			found.sort(
				(a, b) => (scores[b[0]]?.[0] ?? -1) - (scores[a[0]]?.[0] ?? -1),
			);
		set("vulns", found.length + " · " + t("İlk 50", "First 50"));
		for (const x of found.slice(0, 50)) {
			const d = document.createElement("details"),
				h = document.createElement("summary"),
				p = document.createElement("pre");
			h.textContent = x[0] + " · " + x[1] + " " + x[2] + " · " + score(x[0]);
			p.textContent = x.slice(3).join("\n");
			d.append(h, p);
			const a = document.createElement("a");
			a.href = "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(x[0]);
			a.target = "_blank";
			a.rel = "noreferrer";
			a.textContent = "NVD ↗";
			const more = document.createElement("button");
			more.textContent = "Vulnerability Intel →";
			more.onclick = () => linkVic(x[0]);
			d.append(a, more);
			el("vulns").append(d);
		}
	}
	set(
		"release",
		"CISA KEV · " +
			kev.date +
			" · " +
			kev.items.length +
			" CVE　/　FIRST EPSS · " +
			epss.date,
	);
	input("kev").oninput = catalogView;
	el("ti-sort").onclick = () => {
		sorted = !sorted;
		el("ti-sort").setAttribute("aria-pressed", String(sorted));
		catalogView();
	};
	catalogView();
	function graph(row: Row) {
		const div = el("ti-graph");
		div.replaceChildren();
		const ns = "http://www.w3.org/2000/svg";
		function shape(
			tag: string,
			parent: Element,
			attrs: Record<string, number | string>,
			label = "",
		) {
			const e = document.createElementNS(ns, tag);
			for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
			e.textContent = label;
			parent.append(e);
			return e;
		}
		const sources = [...row.sources].slice(0, 10);
		const height = Math.max(112, sources.length * 43 + 10),
			mid = height / 2;
		const svg = shape("svg", div, { viewBox: "0 0 520 " + height });
		shape("rect", svg, {
			x: 325,
			y: mid - 32,
			width: 184,
			height: 64,
			rx: 12,
			fill: "#123746",
			stroke: "#82eedc",
		});
		shape(
			"text",
			svg,
			{ x: 337, y: mid - 6, fill: "#9bf6df", "font-size": 13 },
			row.kind,
		);
		shape(
			"text",
			svg,
			{ x: 337, y: mid + 14, fill: "#fff", "font-size": 12 },
			row.value.length > 20 ? row.value.slice(0, 19) + "…" : row.value,
		);
		sources.forEach(([source, refs], i) => {
			const y = (height * (i + 0.5)) / sources.length;
			shape("path", svg, {
				d: "M205 " + y + " C 260 " + y + " 271 " + mid + " 325 " + mid,
				stroke: "#62c4c8",
				"stroke-width": 2,
				fill: "none",
			});
			const g = shape("g", svg, {
				role: "button",
				tabindex: 0,
				"aria-label": source,
			});
			shape("rect", g, {
				x: 6,
				y: y - 16,
				width: 199,
				height: 32,
				rx: 8,
				fill: "#192c4b",
				stroke: "#4c809b",
			});
			shape(
				"text",
				g,
				{ x: 15, y: y + 5, fill: "#e1f6ff", "font-size": 13 },
				source.slice(0, 24),
			);
			const focus = () => set("ti-ref", source + "\n" + [...refs].join(" · "));
			g.addEventListener("click", focus);
			g.addEventListener("keydown", (e) => {
				if ((e as KeyboardEvent).key === "Enter") focus();
			});
		});
		set(
			"ti-ref",
			[...row.sources]
				.map(([s, v]) => s + " · " + [...v].join(" · "))
				.join("\n"),
		);
	}
	function focus(row: Row) {
		selected = row.value;
		Array.from(el("ti-list").children).forEach((b, i) =>
			b.setAttribute("aria-pressed", String(visible[i] === row)),
		);
		set(
			"ti-type",
			[row.kind, row.scope, reason(row)].filter(Boolean).join(" · "),
		);
		set("ti-value", row.value);
		const c = catalog.get(row.value);
		let description = [
			row.unicode !== row.value ? row.unicode : "",
			row.parent !== row.value ? row.parent : "",
		]
			.filter(Boolean)
			.join(" · ");
		if (row.kind === "CVE")
			description = c
				? score(row.value) + " · " + c.slice(1, 4).join(" · ") + "\n" + c[5]
				: t("Bu KEV anlık görüntüsünde yok.", "Absent from this KEV snapshot.");
		set("ti-desc", description);
		graph(row);
		set("ti-related", "");
		if (row.kind === "CVE")
			button("ti-related", "Vulnerability Intel →", () => linkVic(row.value));
		if (row.kind === "CVE")
			button("ti-related", "CISA KEV ↓", () => {
				input("kev").value = row.value;
				catalogView();
				el("ti-kev").scrollIntoView();
			});
		for (const x of rows
			.filter(
				(x) => x !== row && (x.value === row.parent || x.parent === row.value),
			)
			.slice(0, 10))
			button("ti-related", "↳ " + x.value.slice(0, 64), () => {
				clearFilters();
				draw(x.value);
			});
		set("services", "");
		const sites = sample ? [] : providers(row);
		set(
			"ti-tip",
			sites.length
				? t(
						"Canlı sorgu yapılmadı. Aşağıdaki bağlantılar yalnızca tıkladığında seçili değeri ilgili servise iletir. Kurum içi değerleri paylaşma.",
						"No live lookup. Clicking a link shares the selected value with that provider. Keep internal indicators private.",
					)
				: t(
						"Yalnızca yerel inceleme. URL için ilişkili alan adını seçebilirsin.",
						"Local review only. For URLs, select the related host.",
					),
		);
		for (const [name, url] of sites) {
			const a = document.createElement("a");
			a.href = url;
			a.target = "_blank";
			a.rel = "noreferrer noopener";
			a.textContent = name + " ↗";
			el("services").append(a);
		}
	}
	function draw(preferred = "") {
		const q = input("ti-search").value.toLowerCase().trim(),
			f = input("ti-filter").value;
		visible = rows.filter(
			(x) =>
				(!f ||
					f === x.kind ||
					(f === "shared" && x.sources.size > 1) ||
					(f === "match" && matches(x))) &&
				[x.value, x.unicode, ...x.sources.keys()]
					.join(" ")
					.toLowerCase()
					.includes(q),
		);
		set("ti-list", "");
		for (const x of visible.slice(0, limit))
			button(
				"ti-list",
				x.kind +
					"  ·  " +
					x.value.slice(0, 100) +
					"\n" +
					x.sources.size +
					t(" kaynak", " sources") +
					"  " +
					reason(x),
				() => focus(x),
			);
		el("ti-more").hidden = limit >= visible.length;
		el("ti-focus").hidden = !visible.length;
		if (visible.length)
			focus(visible.find((x) => x.value === preferred) || visible[0]);
		else set("ti-list", t("Eşleşme yok", "No matches"));
		input("ti-hunt").disabled = !visible.some((r) =>
			["IPv4", "IPv6", "DNS", "SHA256"].includes(r.kind),
		);
		set("ti-stats", "");
		for (const [title, n] of [
			[t("Görünen", "Visible"), visible.length + " / " + rows.length],
			[t("Ortak", "Shared"), visible.filter((r) => r.sources.size > 1).length],
			[t("Listede", "Feed hits"), visible.filter(matches).length],
			["CISA KEV", visible.filter((x) => catalog.has(x.value)).length],
		]) {
			const a = document.createElement("div"),
				b = document.createElement("b");
			b.textContent = String(n);
			a.append(b, String(title));
			el("ti-stats").append(a);
		}
	}
	function clearFilters() {
		input("ti-search").value = input("ti-filter").value = "";
		limit = 50;
	}
	function refresh(message = "") {
		const data = group(sample ? demo : live);
		reject = data.rejected;
		reputation(data.rows.map((x) => x.value));
		rows = data.rows.sort(
			(a, b) =>
				Number(matches(b)) - Number(matches(a)) ||
				b.sources.size - a.sources.size ||
				b.count - a.count,
		);
		el("ti-results").hidden = !rows.length;
		el("ti-back").hidden = !sample;
		const select = el("ti-filter") as HTMLSelectElement;
		select.replaceChildren(
			new Option(t("Tümü", "All"), ""),
			new Option(t("Ortak", "Shared"), "shared"),
			new Option(t("Referans eşleşmesi", "Feed matches"), "match"),
		);
		for (const kind of new Set(rows.map((r) => r.kind)))
			select.add(new Option(kind, kind));
		clearFilters();
		draw();
		status(
			[
				sample ? t("Eğitim", "Training") : t("Yerel", "Local"),
				message,
				t("Geçersiz", "Invalid") + " " + reject,
				t("Referans", "Reference") +
					" " +
					current().size +
					" " +
					(sample ? "" : feedName),
			]
				.filter(Boolean)
				.join(" · "),
		);
	}
	function add(items: Evidence[], isSample = false) {
		const target = isSample ? demo : live;
		if (!items.length || target.length + items.length > 5000) {
			status(
				t(
					"1–5.000 giriş gerekli. Liste değişmedi.",
					"1–5,000 inputs required. List unchanged.",
				),
			);
			return;
		}
		sample = isSample;
		target.push(...items);
		set(
			"ti-guide",
			sample
				? t(
						"Eğitim verileri gerçek listenle birleştirilmez.",
						"Training data is isolated.",
					)
				: "",
		);
		refresh();
	}
	const transfer: Transfer = (items, demo) => {
		tab("intel");
		add(items, demo);
		el("ti-state").scrollIntoView({ block: "center" });
	};
	el("ti-add").onclick = () => {
		try {
			add(
				rowsFromText(
					input("indicator").value,
					safe(input("ti-source").value.trim()) || t("Manuel", "Manual"),
				),
			);
		} catch {
			status("TXT / JSON / CSV ?");
		}
	};
	examples.forEach(([title, guide], i) =>
		button("ti-demos", title, () => {
			sample = true;
			demo = fixtures[i].map(([source, value], n) => ({
				source,
				value,
				ref: "#" + (n + 1),
			}));
			sampleFeed = new Set(i === 2 ? [hash] : []);
			set("ti-guide", guide);
			refresh();
		}),
	);
	el("ti-back").onclick = () => {
		sample = false;
		set("ti-guide", "");
		refresh();
	};
	el("ti-clear").onclick = () => {
		generation++;
		demo = [];
		live = [];
		sample = false;
		feed.clear();
		sampleFeed.clear();
		feedName = "";
		for (const k of ["indicator", "ti-source", "ti-feed", "ti-import", "kev"])
			input(k).value = "";
		for (const k of [
			"ti-guide",
			"ti-ref",
			"ti-type",
			"ti-desc",
			"ti-graph",
			"ti-value",
			"ti-related",
			"services",
			"ti-paper",
		])
			set(k, "");
		refresh();
		catalogView();
	};
	for (const k of ["ti-import", "ti-feed"])
		input(k).onchange = async () => {
			const batch = Array.from(input(k).files || []),
				id = ++generation;
			if (!batch.length) return;
			try {
				if (
					batch.length > 20 ||
					batch.some((f) => f.size > 1000000) ||
					batch.reduce((n, f) => n + f.size, 0) > 5000000
				)
					throw Error();
				const list: Evidence[] = [];
				for (const f of batch) {
					const a = rowsFromText(await f.text(), safe(f.name));
					if (a.length + list.length > 5000) throw Error();
					list.push(...a);
				}
				if (id !== generation) return;
				if (k === "ti-feed") {
					const values = list
						.map((e) => normalize(e.value)?.value)
						.filter((x): x is string => !!x);
					if (!values.length) throw Error();
					sample = false;
					set("ti-guide", "");
					feed = new Set(values);
					feedName = safe(batch[0].name);
					refresh(
						t("Atlanan", "Skipped") + " " + (list.length - values.length),
					);
				} else add(list);
			} catch {
				if (id === generation)
					status(
						t(
							"Okunamadı. Biçimi ve boyut sınırlarını kontrol et.",
							"Check format and file size.",
						),
					);
			} finally {
				input(k).value = "";
			}
		};
	for (const k of ["ti-filter", "ti-search"])
		input(k).oninput = () => {
			limit = 50;
			draw();
		};
	el("ti-more").onclick = () => {
		limit += 50;
		draw(selected);
	};
	el("ti-soc").onclick = () =>
		submit(
			visible.map((r) =>
				observation("Intel", [...r.sources.keys()].join(", "), r.kind, [
					r.value,
				]),
			),
			sample,
		);
	el("ti-hunt").onclick = () => {
		const values = visible
			.filter((r) => ["IPv4", "IPv6", "DNS", "SHA256"].includes(r.kind))
			.map((x) => x.value);
		if (values.join("\n").length > 90000) {
			status("≤ 90 KB");
			return;
		}
		tab("hunt");
		document.dispatchEvent(
			new CustomEvent("intel-watch", { detail: { values, sample } }),
		);
	};
	function exported() {
		return visible.map(({ sources, ...x }) => ({
			...x,
			sources: [...sources].map(([name, refs]) => ({ name, refs: [...refs] })),
			reference: matches({ ...x, sources }),
			kev: catalog.has(x.value),
			epss: scores[x.value] || null,
		}));
	}
	el("ti-json").onclick = () =>
		save(
			"intel.json",
			JSON.stringify(
				{
					sample,
					generated: new Date().toISOString(),
					kev: kev.date,
					epss: epss.date,
					feed: sample ? "Demo" : feedName,
					indicators: exported(),
				},
				null,
				2,
			),
		);
	el("ti-csv").onclick = () =>
		save(
			"intel.csv",
			"\ufefftype,value,sources,reference,kev,epss\r\n" +
				exported()
					.map((x) =>
						[
							x.kind,
							x.value,
							x.sources.map((s) => s.name).join(" | "),
							String(x.reference),
							String(x.kev),
							String(x.epss?.[0] ?? ""),
						]
							.map(
								(v) =>
									'"' +
									(/^[\s@+=-]/.test(v) ? "'" : "") +
									v.replaceAll('"', '""') +
									'"',
							)
							.join(","),
					)
					.join("\r\n"),
		);
	el("ti-pdf").onclick = () => {
		const paper = el("ti-paper");
		paper.textContent = [
			"THREAT INTELLIGENCE 2.0",
			new Date().toISOString(),
			el("ti-state").textContent,
			el("release").textContent,
			Math.min(500, visible.length) + " / " + visible.length,
			...visible
				.slice(0, 500)
				.map((x) =>
					[
						x.kind,
						x.value,
						[...x.sources.keys()].join(" · "),
						reason(x),
						x.kind === "CVE" ? score(x.value) : "",
					].join("  "),
				),
		].join("\n\n");
		paper.hidden = false;
		window.print();
		paper.hidden = true;
		paper.textContent = "";
	};
	return transfer;
}
