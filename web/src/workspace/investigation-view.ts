import {
	assess,
	exampleCase,
	type Observation,
	type Packet,
} from "./investigation";
import { normalize, type Transfer } from "./intel";
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (id: string) => document.getElementById("ic-" + id)!;
const field = (id: string) => el(id) as HTMLInputElement;
const set = (id: string, v: string) => (el(id).textContent = v);
function node(box: HTMLElement, tag: string, text = "") {
	const n = document.createElement(tag);
	n.textContent = text;
	box.append(n);
	return n;
}
function button(box: HTMLElement, title: string, fn: () => void) {
	const b = node(box, "button", title);
	b.onclick = fn;
	return b;
}
const fields = ["name", "analyst", "notes", "verdict"];
function blank() {
	return {
		rows: [] as Observation[],
		guide: "",
		meta: {
			name: "IR-" + new Date().toISOString().slice(0, 10),
			analyst: "",
			notes: "",
			verdict: (el("verdict") as HTMLSelectElement).options[0].text,
		},
	};
}
export function setupInvestigation(
	tab: (k: string, id?: string) => void,
	transfer: Transfer,
	download: (name: string, text: string) => void,
	sigma: (id: string) => void,
) {
	let live = blank(),
		active = live,
		analysis = assess([], tr),
		visible: number[] = [],
		focus: number[] | null = null,
		limit = 40,
		worker: Worker | undefined;
	const demo = () => active !== live;
	field("name").value = live.meta.name;
	function save() {
		active.meta = Object.fromEntries(
			fields.map((k) => [k, field(k).value]),
		) as typeof live.meta;
	}
	function use(next: typeof live) {
		save();
		active = next;
		for (const [k, v] of Object.entries(active.meta)) field(k).value = v;
		set("guide", active.guide);
		el("back").hidden = !demo();
		el("input").hidden = demo();
		set(
			"mode",
			demo()
				? t("EĞİTİM · SENTETİK", "TRAINING · SYNTHETIC")
				: t("YEREL VAKA", "LOCAL CASE"),
		);
		analysis = assess(active.rows, tr);
		el("result").hidden = !active.rows.length;
		set("stats", "");
		set("reasons", "");
		set("mitre", "");
		set("key", "");
		set("links", "");
		set("map", "");
		const { links, score, reasons, techniques } = analysis;
		for (const [label, n] of [
			[t("Öncelik / 100", "Priority / 100"), score],
			[t("Kanıt", "Evidence"), active.rows.length],
			[
				t("Ortak varlık", "Shared entities"),
				links.filter((x) => x.sources.length > 1).length,
			],
			["ATT&CK", techniques.length],
		]) {
			node(node(el("stats"), "div", String(label)), "b", String(n));
		}
		(el("bar").firstElementChild as HTMLElement).style.width = score + "%";
		for (const r of reasons) {
			const a = node(el("reasons"), "article");
			button(a, "+" + r.points + " · " + r.title, () => pivot(r.ids));
			node(a, "p", r.action);
		}
		if (!reasons.length)
			set(
				"reasons",
				t(
					"Puanlı koşul yok. Kaynak kapsamını, saat dilimini ve varlık sahiplerini doğrula.",
					"No scored rule. Verify coverage, time zone and asset owners.",
				),
			);
		if (techniques.length)
			node(
				el("mitre"),
				"p",
				t(
					"ATT&CK adayları · Kanıtı doğrula, ardından ilgili Sigma kurallarına bak.",
					"ATT&CK candidates · Verify evidence before reviewing related Sigma rules.",
				),
			);
		for (const x of techniques) {
			const line = node(el("mitre"), "div");
			button(line, x.id + " · " + x.ids.length, () => pivot(x.ids));
			button(line, "Sigma →", () => sigma(x.id));
		}
		for (const [i, l] of links.entries())
			(el("key") as HTMLSelectElement).add(
				new Option(l.key.slice(0, 120) + " · " + l.ids.length, String(i)),
			);
		draw();
		reset();
	}
	function pivot(ids: number[]) {
		field("search").value = "";
		focus = ids;
		limit = 40;
		timeline();
		el("count").scrollIntoView({ block: "center" });
	}
	function draw() {
		const l = analysis.links[+field("key").value];
		set("map", "");
		set("links", "");
		if (!l) {
			set("map", t("Ortak varlık yok", "No entity"));
			return;
		}
		const left = node(el("map"), "div"),
			center = node(el("map"), "strong", l.key),
			right = node(el("map"), "div");
		const groups = new Map<string, number[]>();
		for (const i of l.ids) {
			const s = active.rows[i].source;
			const list = groups.get(s) || [];
			list.push(i);
			groups.set(s, list);
		}
		let n = 0;
		for (const [s, ids] of groups)
			button(n++ % 2 ? right : left, s + "\n" + ids.length + " ↗", () =>
				pivot(ids),
			);
		button(
			el("links"),
			t("Bağlı olaylar", "Linked events") + " · " + l.ids.length,
			() => pivot(l.ids),
		);
		if (normalize(l.key)?.kind === "CVE")
			button(el("links"), "Vulnerability Intel →", () => tab("vic", l.key));
		center.title = l.key;
	}
	el("key").onchange = () => {
		draw();
		pivot(analysis.links[+field("key").value].ids);
	};
	function reset() {
		field("search").value = "";
		focus = null;
		limit = 40;
		timeline();
	}
	function timeline() {
		const q = field("search").value.trim().toLowerCase();
		visible = (focus || active.rows.map((_, i) => i))
			.filter(
				(i) => !q || JSON.stringify(active.rows[i]).toLowerCase().includes(q),
			)
			.sort((a, b) => a - b);
		set(
			"count",
			Math.min(visible.length, limit) + " / " + visible.length + " · UTC",
		);
		set("events", "");
		el("more").hidden = visible.length <= limit;
		for (const i of visible.slice(0, limit)) {
			const r = active.rows[i],
				d = node(el("events"), "details");
			node(
				d,
				"summary",
				[
					"E" + (i + 1),
					r.utc || t("Zaman yok", "Undated"),
					r.source,
					r.host,
					r.user,
				]
					.filter(Boolean)
					.join(" · ") +
					"\n" +
					r.label,
			);
			node(d, "p", r.ref + " · " + r.tech.join(" "));
			for (const key of r.values)
				button(d, key, () => {
					const idx = analysis.links.findIndex((l) => l.key === key);
					if (idx < 0) return;
					field("key").value = String(idx);
					draw();
					pivot(analysis.links[idx].ids);
				});
		}
	}
	el("reset").onclick = reset;
	el("search").oninput = () => {
		limit = 40;
		timeline();
	};
	el("more").onclick = () => {
		limit += 40;
		timeline();
	};
	function accept({ rows, demo: training }: Packet) {
		tab("investigation");
		try {
			const next = training ? (demo() ? active : blank()) : live;
			if (!rows.length || rows.length > 3000) throw Error();
			const merged = [
				...new Map(
					[...next.rows, ...rows].map((r) => [JSON.stringify(r), r]),
				).values(),
			];
			if (
				merged.length > 3000 ||
				merged.reduce((n, r) => n + r.values.length, 0) > 5000 ||
				JSON.stringify(merged).length > 8000000
			)
				throw Error();
			const added = merged.length - next.rows.length;
			next.rows = merged.sort((a, b) =>
				(a.utc || "~").localeCompare(b.utc || "~"),
			);
			use(next);
			set(
				"status",
				t("Yeni kayıt", "New rows") + " · " + added + " / " + rows.length,
			);
		} catch {
			set(
				"status",
				t(
					"Aktarım yapılamadı. Biçim ve UTC saatini kontrol et. En fazla 3.000 kayıt, 5.000 gösterge.",
					"Import failed. Check format and UTC offset. Up to 3,000 records and 5,000 indicators.",
				),
			);
		}
		el("status").scrollIntoView({ block: "center" });
	}
	document.addEventListener("soc-evidence", (e) =>
		accept((e as CustomEvent<Packet>).detail),
	);
	for (const [i, title] of [
		t("01　Fatura\nMail → DNS → EDR", "01　Invoice\nMail → DNS → EDR"),
		t("02　Uzak oturum\n4625 → 4624", "02　Remote access\n4625 → 4624"),
		t("03　Yanlış alarm?\nMail → DNS", "03　False alarm?\nMail → DNS"),
	].entries())
		button(el("examples"), title, () => {
			const x = exampleCase(i, tr),
				next = blank();
			next.meta.name = x.title;
			next.guide = x.guide;
			next.rows = x.rows.sort((a, b) => a.utc.localeCompare(b.utc));
			worker?.terminate();
			worker = undefined;
			set("status", "");
			use(next);
		});
	el("back").onclick = () => {
		set("status", "");
		use(live);
	};
	el("add").onclick = () => {
		const files = Array.from(field("files").files || []),
			text = field("text").value;
		if (
			files.length > 20 ||
			files.reduce((n, f) => n + f.size, text.length) > 10000000
		) {
			set("status", "≤ 20 · 10 MB");
			return;
		}
		worker?.terminate();
		const w = new Worker(
			new URL("./investigation.worker.ts", import.meta.url),
			{ type: "module" },
		);
		worker = w;
		set("status", "…");
		const done = (rows: Observation[], training = false) => {
			w.terminate();
			if (worker !== w) return;
			worker = undefined;
			accept({ rows, demo: training });
		};
		w.onmessage = (e) => done(e.data?.rows || [], !!e.data?.demo);
		w.onerror = () => done([]);
		setTimeout(() => {
			if (worker === w) done([]);
		}, 30000);
		w.postMessage({ files, text, tr });
	};
	function clear() {
		worker?.terminate();
		worker = undefined;
		live = blank();
		field("text").value = field("files").value = "";
		set("status", "");
		use(live);
	}
	el("clear").onclick = () => {
		if (
			confirm(
				t(
					"Örnek ve gerçek inceleme temizlensin mi?",
					"Clear demo and live investigation?",
				),
			)
		)
			clear();
	};
	el("intel").onclick = () => {
		const items = visible.flatMap((i) =>
			active.rows[i].values.map((value) => ({
				value,
				source: "SOC · " + active.rows[i].source,
				ref: active.rows[i].ref,
			})),
		);
		if (items.length) transfer(items, demo());
		else set("count", t("Gösterge yok", "No indicators"));
	};
	el("hunt").onclick = () => {
		const values = [
			...new Set(visible.flatMap((i) => active.rows[i].values)),
		].filter((v) =>
			["DNS", "IPv4", "IPv6", "SHA256"].includes(normalize(v)?.kind || ""),
		);
		if (!values.length || values.join("\n").length > 90000) {
			set(
				"count",
				t(
					"Uygun gösterge yok veya 90 KB aşıldı.",
					"No supported indicator or over 90 KB.",
				),
			);
			return;
		}
		tab("hunt");
		document.dispatchEvent(
			new CustomEvent("intel-watch", { detail: { values, sample: demo() } }),
		);
	};
	function report() {
		save();
		return {
			...active.meta,
			training: demo(),
			generated: new Date().toISOString(),
			...analysis,
			indexBase: 0,
			rows: active.rows,
		};
	}
	el("json").onclick = () =>
		download("incident.json", JSON.stringify(report(), null, 2));
	el("csv").onclick = () =>
		download(
			"timeline.csv",
			"\ufeffEvidence,UTC,Source,Reference,Host,User,Observation,IOC,ATT&CK\r\n" +
				visible
					.map((i) => {
						const r = active.rows[i];
						return [
							"E" + (i + 1),
							r.utc,
							r.source,
							r.ref,
							r.host,
							r.user,
							r.label,
							r.values,
							r.tech,
						]
							.map(
								(v) =>
									'"' +
									String(v)
										.replace(/^(\s*[=+@-])/, "'$1")
										.replaceAll('"', '""') +
									'"',
							)
							.join(",");
					})
					.join("\r\n"),
		);
	el("print").onclick = () => {
		const r = report(),
			root = node(document.body, "div");
		root.id = "incident-print";
		node(root, "h1", (r.training ? "DEMO · " : "") + r.name);
		node(root, "p", [r.generated, r.analyst, r.verdict].join(" · "));
		node(
			root,
			"h2",
			t("İnceleme önceliği", "Triage priority") + " · " + r.score + "/100",
		);
		const refs = (ids: number[]) => ids.map((i) => "E" + (i + 1)).join(", ");
		node(
			root,
			"p",
			t(
				"Otomatik bulgular doğrulama gerektirir. Saatler UTC.",
				"Automated leads require validation. Times in UTC.",
			),
		);
		for (const x of r.reasons)
			node(
				root,
				"p",
				"+" +
					x.points +
					" · " +
					x.title +
					" · " +
					refs(x.ids) +
					"\n" +
					x.action,
			);
		node(root, "h2", t("Analist notları", "Analyst notes"));
		node(root, "p", r.notes);
		node(root, "h2", "ATT&CK");
		for (const x of r.techniques) node(root, "p", x.id + " · " + refs(x.ids));
		node(root, "h2", t("Ortak varlıklar", "Shared entities"));
		for (const x of r.links)
			if (x.sources.length > 1) node(root, "p", x.key + " · " + refs(x.ids));
		node(root, "h2", "UTC");
		r.rows.forEach((e, i) =>
			node(
				root,
				"p",
				[
					"E" + (i + 1),
					e.utc,
					e.source,
					e.ref,
					e.host,
					e.user,
					e.label,
					e.values.join(", "),
				]
					.filter(Boolean)
					.join(" · "),
			),
		);
		try {
			window.print();
		} finally {
			root.remove();
		}
	};
	return clear;
}
