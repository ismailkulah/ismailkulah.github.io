import { catalog, cases, type Item } from "./win-data";
import { submit, observation } from "./investigation";
import { normalize, type Transfer } from "./intel";
import index from "../detection/index.json";
import rules from "./rules.json";
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (k: string) => document.getElementById("w-" + k)!,
	f = (k: string) => el(k) as HTMLInputElement,
	v = (k: string) => f(k).value;
function node(p: HTMLElement, k: string, s = "") {
	const n = document.createElement(k);
	n.textContent = s;
	p.append(n);
	return n;
}
function btn(p: string, label: string, click: () => void) {
	const b = node(el(p), "button", label);
	b.onclick = click;
	return b;
}
export function setupWin(
	transfer: Transfer,
	download: (name: string, s: string) => void,
	tab: (k: string) => void,
) {
	const lib = catalog(tr);
	function book() {
		el("book").replaceChildren();
		for (const [k, s] of lib)
			if ((k + s).toLowerCase().includes(v("ref").toLowerCase()))
				node(el("book"), "p", k + " · " + s);
	}
	f("ref").oninput = book;
	book();
	let rows: Item[] = [],
		view: Item[] = [],
		by = new Map<number, Item>(),
		sample = false,
		worker: Worker | undefined,
		timer = 0,
		limit = 50,
		bin = -1,
		start = 0,
		width = 1;
	const describe = (e: Item) =>
		lib.get(e.ch + " " + e.r.EventID) ||
		t(
			"Sağlayıcı ve kanal bilgilerini doğrula.",
			"Verify provider and channel.",
		);
	const label = (e: Item) =>
		"#" + e.n + " · " + e.ch + " " + e.r.EventID + " · " + e.points + "/100";
	const values = (e: Item) =>
		[
			e.r.SourceIp,
			e.r.DestinationIp,
			e.r.QueryName,
			e.r.DestinationHostname,
			e.r.SHA256,
		].filter((x) => x && normalize(x));
	function reset() {
		bin = -1;
		limit = 50;
		f("risk").value = "0";
		f("channel").value = f("find").value = "";
	}
	function invalidate() {
		worker?.terminate();
		worker = undefined;
		clearTimeout(timer);
		rows = [];
		view = [];
		by.clear();
		reset();
		el("out").hidden = true;
		for (const k of [
			"detail",
			"list",
			"state",
			"guide",
			"tree",
			"time",
			"entities",
			"notice",
			"msg",
			"range",
			"count",
			"stats",
		])
			el(k).replaceChildren();
		sample = false;
	}
	function clear() {
		invalidate();
		for (const k of ["file", "text", "notes", "case", "ref"]) f(k).value = "";
		book();
	}
	el("clear").onclick = clear;
	f("text").oninput = () => {
		invalidate();
		f("file").value = "";
	};
	f("file").onchange = () => {
		invalidate();
		f("text").value = "";
	};
	function run() {
		const demo = sample,
			note = el("guide").textContent;
		invalidate();
		sample = demo;
		el("guide").textContent = note;
		const files = Array.from(f("file").files || []),
			text = v("text");
		const state = el("state");
		if (
			files.reduce((a, x) => a + x.size, 0) + new Blob([text]).size >
				32000000 ||
			(!files.length && !text.trim())
		) {
			state.textContent = t(
				"1 bayt – 32 MB gerekli",
				"1 byte – 32 MB required",
			);
			return;
		}
		state.textContent = t(
			"Kayıtlar ve SigmaHQ kuralları inceleniyor…",
			"Reviewing events and SigmaHQ rules…",
		);
		const w = (worker = new Worker(
			new URL("./win.worker.ts", import.meta.url),
			{ type: "module" },
		));
		function finish(d: any) {
			if (worker !== w) return;
			clearTimeout(timer);
			w.terminate();
			worker = undefined;
			if (d.error) {
				state.textContent = d.error;
				return;
			}
			rows = d.rows;
			by = new Map(rows.map((e) => [e.n, e]));
			for (const e of rows)
				e.ids = [
					...new Set([...e.ids, ...e.hits.flatMap((i) => index.rules[i].ids)]),
				];
			state.textContent = sample
				? t("Eğitim vakası", "Training case")
				: t("Yerel veri", "Local data");
			el("notice").textContent = [
				t("Atlanan kayıt/blok", "Skipped records/chunks") + " " + d.skipped,
				t("Zamanı belirsiz", "Unknown time") +
					" " +
					rows.filter((x) => !x.r._time).length,
				"SigmaHQ · " +
					d.tested +
					t(" uygulanabilir kural, ", " applicable rules, ") +
					d.unsupported +
					t(" derlenemeyen aday", " unsupported candidates"),
				d.limited
					? t("Tarama kısmi · işlem sınırı", "Partial scan · operation limit")
					: "",
				t(
					"Yalnızca desteklenen kaynak ve koşullar taranır. ATT&CK etiketleri araştırma ipucudur.",
					"Only supported sources and conditions are scanned. ATT&CK tags are leads.",
				),
			]
				.filter(Boolean)
				.join(" · ");
			el("out").hidden = false;
			render();
			el("guide").scrollIntoView({ block: "start" });
		}
		w.onmessage = (e) => finish(e.data);
		w.onerror = () => finish({ error: t("Okuma hatası", "Read error") });
		timer = window.setTimeout(
			() =>
				finish({
					error: t(
						"Süre aşıldı. Daha küçük bir dosya seç.",
						"Timeout. Choose a smaller file.",
					),
				}),
			45000,
		);
		w.postMessage({
			files,
			text,
			tr,
			rules: rules.map((s, i) =>
				index.rules[i].path.startsWith("windows/") ? s : "",
			),
		});
	}
	el("run").onclick = run;
	for (const c of cases(tr))
		btn("cases", c.name, () => {
			clear();
			sample = true;
			f("text").value = JSON.stringify(c.rows, null, 2);
			el("guide").textContent = c.note;
			run();
		});
	document.addEventListener("windows-events", (ev) => {
		const d = (ev as CustomEvent).detail;
		clear();
		tab("winlog");
		sample = d.sample;
		f("text").value = d.text;
		run();
	});
	function detail(e: Item) {
		const box = el("detail");
		box.replaceChildren();
		for (const b of el("list").children)
			b.setAttribute(
				"aria-pressed",
				String((b as HTMLElement).dataset.n === String(e.n)),
			);
		node(box, "small", label(e));
		node(box, "p", describe(e));
		if (e.ch === "Security" && e.r.LogonType) {
			const types: Record<string, string> = {
				"2": t("Etkileşimli", "Interactive"),
				"3": t("Ağ", "Network"),
				"5": t("Servis", "Service"),
				"7": t("Kilit açma", "Unlock"),
				"10": t("Uzak etkileşimli", "Remote interactive"),
				"11": t("Önbellek", "Cached interactive"),
			};
			node(
				box,
				"p",
				"LogonType " + e.r.LogonType + " · " + (types[e.r.LogonType] || "—"),
			);
		}
		if (
			e.ch === "Security" &&
			["4768", "4769", "4771", "4776"].includes(e.r.EventID)
		)
			node(
				box,
				"p",
				(e.r.EventID === "4776" ? "NTLM" : "Kerberos") +
					" · " +
					(e.r.Workstation || e.r.SourceIp || "—") +
					" · " +
					(e.r.Status || "—"),
			);

		for (const why of e.why) node(box, "strong", why + "  ");
		if (e.ids.length) node(box, "p", "ATT&CK · " + e.ids.join(" / "));
		for (const id of [e.parent, ...e.related]) {
			const x = by.get(id);
			if (x) btn("detail", "↳ " + label(x), () => detail(x));
		}
		for (const i of e.hits)
			btn("detail", "SigmaHQ · " + index.rules[i].title + " →", () =>
				replay([e], i),
			);
		if (e.r.ScriptBlockTextFull || e.r.ScriptBlockText)
			node(box, "pre", e.r.ScriptBlockTextFull || e.r.ScriptBlockText);
		node(box, "pre", JSON.stringify(e.r, null, 2));
		box.scrollTop = 0;
	}
	function replay(items: Item[], i?: number) {
		const data = items.map((x) =>
			x.r.ScriptBlockTextFull
				? { ...x.r, ScriptBlockText: x.r.ScriptBlockTextFull }
				: x.r,
		);
		if (!data.length || new Blob([JSON.stringify(data)]).size > 5000000) {
			el("msg").textContent = "1 B – 5 MB";
			return;
		}
		document.dispatchEvent(
			new CustomEvent("replay-events", {
				detail: {
					items: data,
					sample,
					windows: true,
					yaml:
						i === undefined
							? "title: Windows Event " +
								data[0].EventID +
								"\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: " +
								data[0].EventID +
								"\n  condition: selection"
							: rules[i],
				},
			}),
		);
	}
	function list() {
		el("list").replaceChildren();
		for (const x of view.slice(0, limit)) {
			const r = x.r,
				b = btn(
					"list",
					label(x) +
						"\n" +
						(r._time || "—") +
						"\n" +
						[r.Computer, r.User, r.Image || r.SourceIp || r.ServiceName]
							.filter(Boolean)
							.join(" · ")
							.slice(0, 100),
					() => detail(x),
				);
			b.dataset.n = String(x.n);
			if (x.points >= 50) b.className = "hot";
		}
		el("more").hidden = view.length <= limit;
	}
	el("more").onclick = () => {
		limit += 50;
		list();
	};
	function render() {
		for (const k of ["detail", "stats", "tree", "entities", "time", "msg"])
			el(k).replaceChildren();
		const q = v("find").trim().toLowerCase();
		const all = rows.filter(
			(e) =>
				(!v("channel") || e.ch === v("channel")) &&
				(v("risk") === "sigma" ? e.hits.length : e.points >= +v("risk")) &&
				(!q || JSON.stringify([e.r, e.ids, e.why]).toLowerCase().includes(q)),
		);
		const dated = all.filter((x) => x.r._time),
			ms = (e: Item) => Date.parse(e.r._time);
		start = dated.length ? ms(dated[0]) : 0;
		width = dated.length
			? Math.ceil((ms(dated[dated.length - 1]) - start + 1) / 24)
			: 1;
		const bucket = (e: Item) => Math.floor((ms(e) - start) / width);
		view = bin < 0 ? all : dated.filter((e) => bucket(e) === bin);
		const bars = Array.from({ length: 24 }, () => ({ n: 0, hot: false }));
		for (const e of dated) {
			const b = bars[bucket(e)];
			b.n++;
			if (e.points >= 50) b.hot = true;
		}
		const max = Math.max(...bars.map((b) => b.n));
		if (max)
			bars.forEach((b, i) => {
				const button = btn("time", "", () => {
					bin = bin === i ? -1 : i;
					limit = 50;
					render();
				});
				button.title = new Date(start + width * i).toISOString() + " · " + b.n;
				button.setAttribute("aria-label", button.title);
				button.setAttribute("aria-pressed", String(bin === i));
				button.style.height = (100 * b.n) / max + "%";
				button.style.opacity = bin === i ? "1" : b.n ? ".78" : ".15";
				if (b.hot) button.className = "hot";
			});
		el("range").textContent = max
			? new Date(start + width * Math.max(bin, 0)).toISOString() +
				" → " +
				new Date(start + width * (bin < 0 ? 24 : bin + 1) - 1).toISOString() +
				t(
					" · Turuncu ≥50. Filtrelemek için sütuna bas.",
					" · Orange ≥50. Select a bar to filter.",
				)
			: "—";
		el("count").textContent = view.length + " / " + rows.length;
		for (const [k, n] of [
			[t("Olay", "Events"), view.length],
			[
				t("Cihaz", "Hosts"),
				new Set(view.map((x) => x.r.Computer).filter(Boolean)).size,
			],
			[
				t("Öncelik ≥50", "Priority ≥50"),
				view.filter((e) => e.points >= 50).length,
			],
			["SigmaHQ", view.filter((e) => e.hits.length).length],
		] as const)
			node(node(el("stats"), "div", k), "b", String(n));
		for (const k of ["User", "SourceIp", "DestinationIp"]) {
			const m = new Map<string, number[]>();
			for (const e of view) {
				const a = e.r[k];
				if (!a || a === "-") continue;
				const n = m.get(a) || [0, 0];
				n[0]++;
				if (e.r.EventID === "4625") n[1]++;
				m.set(a, n);
			}
			for (const [a, n] of [...m].sort((a, b) => b[1][0] - a[1][0]).slice(0, 5))
				btn(
					"entities",
					k + " · " + a + " ×" + n[0] + (n[1] ? " / 4625 ×" + n[1] : ""),
					() => {
						f("find").value = a;
						bin = -1;
						render();
					},
				);
		}
		list();
		if (view.length)
			detail(view.reduce((a, b) => (a.points >= b.points ? a : b)));
		else
			node(
				el("detail"),
				"p",
				t("Sonuç yok. Filtreleri sıfırla.", "No results. Reset filters."),
			);
		const children = new Map<number, Item[]>(),
			seen = new Set<number>();
		for (const e of view)
			if (e.r.Image || e.parent) {
				const a = children.get(e.parent) || [];
				a.push(e);
				children.set(e.parent, a);
				seen.add(e.n);
			}
		function branch(e: Item, level: number) {
			if (level > 20 || el("tree").childElementCount >= 500) return;
			btn(
				"tree",
				"  ".repeat(level) +
					"↳ #" +
					e.n +
					" " +
					(e.r.Image || e.r.EventID) +
					" · " +
					(e.r.ProcessId || "—"),
				() => {
					detail(e);
					el("detail").scrollIntoView({ block: "center" });
				},
			);
			for (const x of children.get(e.n) || []) branch(x, level + 1);
		}
		for (const [parent, a] of children)
			if (!seen.has(parent)) for (const x of a) branch(x, 0);
		node(
			el("tree"),
			"p",
			el("tree").childElementCount +
				" / " +
				seen.size +
				t(
					" · En fazla 500 düğüm, 20 alt düzey",
					" · Max 500 nodes, 20 child levels",
				),
		);
	}
	for (const k of ["find", "channel", "risk"])
		f(k).oninput = () => {
			bin = -1;
			limit = 50;
			render();
		};
	el("reset").onclick = () => {
		reset();
		render();
	};
	el("d2").onclick = () =>
		replay(view, view.find((e) => e.hits.length)?.hits[0]);
	el("ad").onclick = () =>
		document.dispatchEvent(
			new CustomEvent("identity-events", { detail: { items: view, sample } }),
		);
	el("soc").onclick = () => {
		if (!view.length || view.length > 3000) {
			el("msg").textContent = "SOC · 1–3000";
			return;
		}
		submit(
			view.map((e) =>
				observation(
					"Windows",
					"#" + e.n,
					label(e) + " " + describe(e) + " " + e.why.join(" "),
					values(e),
					e.r._time,
					e.r.Computer,
					e.r.User,
					e.ids,
				),
			),
			sample,
		);
	};
	el("intel").onclick = () => {
		const items = view.flatMap((e) =>
			values(e).map((value) => ({ value, source: "Windows", ref: "#" + e.n })),
		);
		if (!items.length || items.length > 5000) {
			el("msg").textContent = "IOC · 1–5000";
			return;
		}
		transfer(items, sample);
	};
	function report() {
		return {
			case: v("case"),
			notes: v("notes"),
			generated: new Date().toISOString(),
			sample,
			guide: el("guide").textContent,
			scope: el("notice").textContent,
			revision: index.revision,
			filters: [v("find"), v("risk"), v("channel"), el("range").textContent],
			total: rows.length,
			events: view.map((e) => ({
				...e,
				description: describe(e),
				sigma: e.hits.map((i) => index.rules[i].title),
			})),
		};
	}
	el("json").onclick = () =>
		download("windows.json", JSON.stringify(report(), null, 2));
	function paper() {
		const a = report(),
			box = document.createElement("main");
		node(box, "h1", "Windows Event Log Analyzer Pro · " + a.case);
		node(
			box,
			"p",
			a.generated +
				" · " +
				(sample ? t("Eğitim", "Training") : t("Yerel", "Local")) +
				" · " +
				view.length +
				" / " +
				a.total,
		);
		node(
			box,
			"p",
			[
				a.guide,
				a.notes,
				a.scope,
				a.filters.join(" · "),
				"SigmaHQ " + a.revision,
			].join("\n"),
		);
		for (const e of a.events) {
			node(box, "h3", label(e) + " · " + e.r._time + " · " + e.r.Computer);
			node(
				box,
				"p",
				[e.description, ...e.why, ...e.ids, ...e.sigma].join(" · "),
			);
			node(
				box,
				"pre",
				JSON.stringify(
					{ parent: e.parent, related: e.related, ...e.r },
					null,
					2,
				),
			);
		}
		return box;
	}
	el("html").onclick = () =>
		download(
			"windows.html",
			'<!doctype html><meta charset="utf-8"><title>Windows · UTC</title><style>body{margin:auto;max-width:900px;padding:4%;color:#18314c;font:16px/1.6 system-ui}h3{border-top:2px solid teal;padding-top:12px}p,pre{white-space:pre-wrap;overflow-wrap:anywhere}pre{background:#eef5f8;padding:12px}</style>' +
				paper().outerHTML,
		);
	el("print").onclick = () => {
		const p = paper();
		p.id = "w-paper";
		document.body.append(p);
		try {
			window.print();
		} finally {
			p.remove();
		}
	};
	return clear;
}
