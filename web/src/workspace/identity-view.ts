import { analyze, categories, scenarios } from "./identity";
import type { Item } from "./win-data";
import { normalize, type Transfer } from "./intel";
import { submit, observation } from "./investigation";
type Entry = ReturnType<typeof analyze>[number];
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (k: string) => document.getElementById("ad-" + k)!,
	f = (k: string) => el(k) as HTMLInputElement;
function add(k: string, tag: string, s: string) {
	const n = document.createElement(tag);
	n.textContent = s;
	el(k).append(n);
	return n;
}
function btn(k: string, s: string, click: () => void) {
	const b = add(k, "button", s);
	b.onclick = click;
	return b;
}
export function setupIdentity(
	tab: (k: string) => void,
	transfer: Transfer,
	download: (name: string, text: string) => void,
) {
	let rows: Entry[] = [],
		view: Entry[] = [],
		mode = -1,
		sample = false,
		limit = 50,
		w: Worker | undefined,
		timer = 0;
	const lookup = new Map<number, Entry>();
	function clear(keep = false) {
		el("run").hidden = false;
		w?.terminate();
		w = undefined;
		clearTimeout(timer);
		rows = [];
		view = [];
		lookup.clear();
		mode = -1;
		sample = false;
		f("find").value = "";
		f("high").checked = false;
		if (!keep) f("files").value = f("text").value = "";
		for (const k of ["state", "guide", "kpi", "tabs", "list", "detail", "msg"])
			el(k).replaceChildren();
		el("out").hidden = true;
	}
	const label = (x: Entry) =>
		"#" + x.n + " · " + x.r.EventID + " · " + categories[x.kind];
	function detail(x: Entry) {
		el("detail").replaceChildren();
		for (const b of el("list").children)
			b.setAttribute(
				"aria-pressed",
				String((b as HTMLElement).dataset.n === String(x.n)),
			);
		add("detail", "small", label(x));
		add(
			"detail",
			"h3",
			x.reasons.join(" · ") || t("Bağlam kaydı", "Context event"),
		);
		add("detail", "p", x.advice);
		for (const [name, value] of [
			[t("İşlemi yapan", "Actor"), x.actor],
			[t("Hesap / üye", "Account / member"), x.subject],
			[t("Hedef", "Target"), x.target],
			[t("Kaynak", "Origin"), x.origin],
		])
			if (value && value !== "-") add("detail", "p", name + " · " + value);

		if (x.links.length)
			add("detail", "small", t("ÖNCEKİ KAYITLAR", "PRECEDING EVENTS"));
		for (const n of x.links) {
			const a = lookup.get(n);
			if (a) btn("detail", "↳ " + label(a), () => detail(a));
		}
		add("detail", "pre", JSON.stringify(x.r, null, 2));
		el("detail").scrollTop = 0;
	}
	function draw() {
		const q = f("find").value.trim().toLowerCase();
		view = rows.filter(
			(x) =>
				(mode < 0 || x.kind === mode) &&
				(!f("high").checked || x.rank === 2) &&
				(!q || JSON.stringify(x.r).toLowerCase().includes(q)),
		);
		for (const k of ["kpi", "tabs", "detail", "list", "msg"])
			el(k).replaceChildren();
		[t("Tümü", "All"), ...categories].forEach((name, i) =>
			btn("tabs", name, () => {
				mode = i - 1;
				limit = 50;
				draw();
			}).setAttribute("aria-pressed", String(mode === i - 1)),
		);
		for (const [name, n] of [
			[t("Olay", "Events"), view.length],
			[t("Öncelikli", "Priority"), view.filter((x) => x.rank === 2).length],
			[t("Bağlantılı", "Linked"), view.filter((x) => x.links.length).length],
			[
				t("Cihaz", "Hosts"),
				new Set(view.map((x) => x.r.Computer).filter(Boolean)).size,
			],
		] as const) {
			const b = document.createElement("b");
			b.textContent = String(n);
			add("kpi", "div", name).append(b);
		}
		for (const x of view.slice(0, limit)) {
			const b = btn(
				"list",
				label(x) +
					"\n" +
					(x.r._time || "—") +
					"\n" +
					[x.subject, x.target, x.origin]
						.filter(Boolean)
						.join(" · ")
						.slice(0, 130),
				() => detail(x),
			);
			b.dataset.n = String(x.n);
			if (x.rank === 2) b.className = "urgent";
		}
		el("more").hidden = limit >= view.length;
		if (view.length) detail(view.reduce((a, b) => (a.rank >= b.rank ? a : b)));
		else
			add(
				"detail",
				"p",
				t("Filtreyle eşleşen olay yok.", "No matching events."),
			);
	}
	function show(items: Item[], skipped = 0) {
		rows = analyze(items, tr);
		for (const x of rows) lookup.set(x.n, x);
		el("state").textContent = [
			sample ? t("Eğitim", "Training") : t("Yerel", "Local"),
			rows.length + " / " + items.length + t(" kapsam içi", " in scope"),
			t("Atlanan kayıt/blok ", "Skipped records/chunks ") + skipped,
			t("Zamanı belirsiz ", "Unknown time ") +
				rows.filter((x) => !x.r._time).length,
		].join(" · ");
		if (!rows.length) {
			el("state").textContent += t(
				" · Channel ve EventID alanlarını kontrol et.",
				" · Check Channel and EventID.",
			);
			return;
		}
		el("out").hidden = false;
		limit = 50;
		draw();
		el("state").scrollIntoView({ block: "center" });
	}
	function run() {
		const files = Array.from(f("files").files || []),
			text = f("text").value,
			demo = sample,
			note = el("guide").textContent;
		clear(true);
		sample = demo;
		el("guide").textContent = note;
		if (
			files.reduce((s, x) => s + x.size, 0) + new Blob([text]).size >
				32000000 ||
			(!files.length && !text.trim())
		) {
			el("state").textContent = "1 B – 32 MB";
			return;
		}
		el("state").textContent = t("Kayıtlar okunuyor…", "Reading events…");
		const worker = (w = new Worker(
			new URL("./win.worker.ts", import.meta.url),
			{ type: "module" },
		));
		function done(data: { error?: string; rows: Item[]; skipped?: number }) {
			if (w !== worker) return;
			clearTimeout(timer);
			worker.terminate();
			w = undefined;
			if (data.error) el("state").textContent = data.error;
			else show(data.rows, data.skipped);
		}
		worker.onmessage = (e) => done(e.data);
		worker.onerror = () =>
			done({ error: t("Dosya okunamadı.", "Read error."), rows: [] });
		timer = window.setTimeout(
			() => done({ error: t("Süre aşıldı.", "Timeout."), rows: [] }),
			45000,
		);
		worker.postMessage({ files, text, tr, rules: [] });
	}
	for (const c of scenarios(tr))
		btn("demo", c.name, () => {
			clear();
			sample = true;
			el("guide").textContent = c.note;
			f("text").value = JSON.stringify(c.data, null, 2);
			run();
		});
	el("run").onclick = run;
	el("clear").onclick = () => clear();
	f("files").onchange = () => {
		clear(true);
		f("text").value = "";
	};
	f("text").oninput = () => {
		clear(true);
		f("files").value = "";
	};
	for (const k of ["high", "find"])
		f(k).oninput = () => {
			limit = 50;
			draw();
		};
	el("more").onclick = () => {
		limit += 50;
		draw();
	};
	el("win").onclick = () => {
		const text = JSON.stringify(view.map((x) => x.r));
		if (!view.length || new Blob([text]).size > 32000000) {
			el("msg").textContent = "1 – 32 MB";
			return;
		}
		document.dispatchEvent(
			new CustomEvent("windows-events", { detail: { sample, text } }),
		);
	};
	el("json").onclick = () =>
		download(
			"identity.json",
			JSON.stringify(
				{
					generated: new Date().toISOString(),
					sample,
					summary: el("state").textContent,
					guide: el("guide").textContent,
					filters: {
						category: categories[mode] || "All",
						query: f("find").value,
						priority: f("high").checked,
					},
					events: view,
				},
				null,
				2,
			),
		);
	el("soc").onclick = () => {
		if (!view.length || view.length > 3000) {
			el("msg").textContent = "SOC · 1–3000";
			return;
		}
		submit(
			view.map((x) =>
				observation(
					"AD",
					"#" + x.n,
					[label(x), x.target, ...x.reasons].join(" · "),
					normalize(x.origin) ? [x.origin] : [],
					x.r._time,
					x.r.Computer,
					x.subject,
					[],
				),
			),
			sample,
		);
	};
	el("intel").onclick = () => {
		const a = view
			.filter((x) => x.origin && normalize(x.origin))
			.map((x) => ({ value: x.origin, source: "AD", ref: "#" + x.n }));
		if (!a.length || a.length > 5000) {
			el("msg").textContent = t(
				"1–5000 geçerli gösterge gerekli.",
				"1–5000 valid indicators required.",
			);
			return;
		}
		transfer(a, sample);
	};
	document.addEventListener("identity-events", (e) => {
		const d = (e as CustomEvent).detail;
		clear();
		tab("identity");
		sample = d.sample;
		show(d.items);
		el("run").hidden = true;
	});
	el("run").hidden = false;
	return () => clear();
}
