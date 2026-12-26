import type { evaluate, Params } from "./detection2";
import { lessons } from "./detection2-demo";
import { platforms } from "../detection/engine";
import index from "../detection/index.json";
import rules from "./rules.json";
import { observation, submit } from "./investigation";
import { normalize, type Transfer } from "./intel";
type Result = ReturnType<typeof evaluate>;
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (s: string) => document.getElementById("de-" + s)!;
const field = (s: string) => el(s) as HTMLInputElement;
const val = (s: string) => field(s).value;
const set = (s: string, text: string) => (el(s).textContent = text);
function node(box: HTMLElement, tag: string, text = "") {
	const n = document.createElement(tag);
	n.textContent = text;
	box.append(n);
	return n;
}
function btn(box: HTMLElement, label: string, fn: () => void) {
	const b = node(box, "button", label);
	b.onclick = fn;
	return b;
}
const pct = (a: number, b: number) =>
	b ? ((100 * a) / b).toFixed(1) + "%" : "—";
const names: Record<string, string> = {
	metadata: t("Açıklama, yazar ve seviye", "Description, author and level"),
	source: t("Ürün ve günlük türü", "Product and log type"),
	attack: "ATT&CK ID",
	unused: t("Tüm seçimler kullanılıyor", "No unused selections"),
	fp: t("Yanlış pozitif açıklaması", "FP guidance"),
	fields: t("Her alanda en az bir değer", "All fields observed"),
	labels: t("Her iki etiket mevcut", "Both labels present"),
	positive: t("Etiketli zararlı olay kaçmadı", "All known positives caught"),
	negative: t("Etiketli normal olay tetiklemedi", "No known negatives matched"),
};
export function setupD2(
	tab: (k: string) => void,
	transfer: Transfer,
	download: (name: string, text: string) => void,
) {
	let worker: Worker | undefined,
		result: Result | undefined,
		training = false,
		filter = "",
		limit = 25,
		revision = 0;
	const list = el("library") as HTMLSelectElement,
		platform = el("platform") as HTMLSelectElement,
		domain = el("domain") as HTMLSelectElement;
	const demos = lessons(tr);
	platforms.forEach((p, i) => platform.add(new Option(p, String(i))));
	index.matrices.forEach((m, i) => domain.add(new Option(m.domain, String(i))));
	const tagged = new Map<string, number[]>();
	index.rules.forEach((r, i) => {
		for (const id of r.ids) {
			const a = tagged.get(id) || [];
			a.push(i);
			tagged.set(id, a);
		}
	});
	function library() {
		const q = val("find").toLowerCase().trim();
		list.replaceChildren();
		index.rules.forEach((r, i) => {
			if (
				(r.title + " " + r.ids.join(" ") + " " + r.source)
					.toLowerCase()
					.includes(q)
			)
				list.add(new Option(r.title, String(i)));
		});
	}
	function load(i: number) {
		if (!rules[i]) return;
		invalidate();
		field("yaml").value = rules[i];
		set("guide", "");
		field("map").value = "";
		set(
			"origin",
			"SigmaHQ · " +
				index.rules[i].author +
				" · DRL 1.1 · " +
				index.rules[i].path,
		);
		set("guide", "");
		field("ex").value = field("map").value = "";
		el("yaml").scrollIntoView({ block: "center" });
	}
	el("find").oninput = library;
	el("load").onclick = () => {
		if (list.value) load(+list.value);
	};
	let activated = false;
	function heat() {
		if (!activated) return;
		const m = index.matrices[+domain.value],
			live = new Set(
				val("deployed")
					.toUpperCase()
					.match(/T\d{4}(?:\.\d{3})?/g) || [],
			),
			current = new Set(result?.tags);
		const rows = m.techniques.map((x) => {
			const ids = [x.id, ...x.aliases],
				matches = [...new Set(ids.flatMap((id) => tagged.get(id) || []))];
			return {
				x,
				matches,
				deployed: ids.some((id) => live.has(id)),
				test: ids.some((id) => current.has(id)),
			};
		});
		set(
			"summary",
			m.version +
				" · " +
				rows.length +
				" " +
				t("teknik", "techniques") +
				" · SigmaHQ " +
				rows.filter((x) => x.matches.length).length +
				" · " +
				t("Bildirilen", "Declared") +
				" " +
				rows.filter((x) => x.deployed).length +
				" · " +
				t("Katalog boşluğu", "Catalog gaps") +
				" " +
				rows.filter((x) => !x.matches.length).length,
		);
		set("heat", "");
		set("pick", "");
		for (const tactic of m.tactics) {
			const col = node(el("heat"), "div");
			node(col, "b", tactic.name);
			for (const r of rows.filter((r) => r.x.phases.includes(tactic.key))) {
				const b = btn(
					col,
					r.x.id + " · " + r.matches.length + "\n" + r.x.name,
					() => {
						set("pick", "");
						node(el("pick"), "h4", r.x.id + " · " + r.x.name);
						node(el("pick"), "p", r.x.summary);
						if (!r.matches.length)
							node(
								el("pick"),
								"p",
								t(
									"Bu teknik için katalogda kural yok.",
									"No catalog rule for this technique.",
								),
							);
						for (const i of r.matches)
							btn(el("pick"), index.rules[i].title, () => load(i));
						el("pick").scrollIntoView({ block: "nearest" });
					},
				);
				b.className =
					(r.deployed
						? "live"
						: r.matches.length >= 10
							? "many"
							: r.matches.length
								? "some"
								: "") + (r.test ? " test" : "");
			}
		}
	}
	function activate() {
		if (!activated) {
			activated = true;
			library();
			heat();
		}
	}
	domain.onchange = heat;
	el("deployed").onchange = heat;
	function invalidate() {
		revision++;
		worker?.terminate();
		worker = undefined;
		const had = !!result;
		result = undefined;
		el("result").hidden = true;
		set("status", "");
		for (const k of [
			"title",
			"fields",
			"stats",
			"impact",
			"context",
			"alerts",
			"checks",
			"events",
			"queries",
			"rate",
			"note",
			"filters",
			"tabs",
		])
			set(k, "");
		if (had) heat();
	}
	function clear(keepInventory = false) {
		if (!keepInventory) field("deployed").value = "";
		invalidate();
		training = false;
		for (const k of ["yaml", "data", "file", "ex", "map", "find"])
			field(k).value = "";
		set("origin", "");
		set("guide", "");
		field("group").value = "Computer";
		field("win").value = "10";
		field("min").value = "2";
		platform.selectedIndex = 0;
		library();
		heat();
	}
	function params(): Params {
		return {
			yaml: val("yaml"),
			input: val("data"),
			vendor: +platform.value,
			override: val("map"),
			except: val("ex"),
			group: val("group").trim(),
			minutes: +val("win"),
			minimum: +val("min"),
		};
	}
	function queries(i: number) {
		if (!result) return;

		set("queries", "");
		set("tabs", "");
		platforms.forEach((p, j) =>
			btn(el("tabs"), p, () => queries(j)).setAttribute(
				"aria-pressed",
				String(i === j),
			),
		);
		const draft = result.drafts[i],
			box = el("queries");
		node(
			box,
			"p",
			Object.entries(draft.mapping)
				.map(([k, v]) => k + " → " + v)
				.join(" · "),
		);
		if (draft.unmapped.length || /YOUR_/.test(draft.query) || i === 1)
			node(
				box,
				"p",
				t(
					"⚠ Kaynak ve özel alan kontrolü gerekiyor. ",
					"⚠ Check source and custom fields. ",
				) + draft.unmapped.join(", "),
			);
		for (const [label, s] of [
			[t("Olayları getir", "Retrieve events"), draft.query],
			[t("Toplam eşleşmeyi ölç", "Count matching events"), draft.count],
		]) {
			node(box, "h4", label);
			node(box, "pre", s);
			const b = btn(box, t("Kopyala", "Copy"), async () => {
				try {
					await navigator.clipboard.writeText(s);
					b.textContent = "✓";
				} catch {
					b.textContent = "Ctrl / ⌘ C";
				}
			});
		}
	}
	function events() {
		if (!result) return;
		const data = result.events;
		set("filters", "");
		set("events", "");
		const select = (k: string) =>
			data.filter((e) => !k || (k === "removed" && e.removed) || e.last === k);
		for (const k of ["", "TP", "FP", "FN", "TN", "HIT", "MISS", "removed"]) {
			btn(
				el("filters"),
				(k === "removed" ? t("Hariç", "Excluded") : k || t("Tümü", "All")) +
					" · " +
					select(k).length,
				() => {
					filter = k;
					limit = 25;
					events();
				},
			).setAttribute("aria-pressed", String(filter === k));
		}
		const subset = select(filter);
		el("more").hidden = limit >= subset.length;
		for (const e of subset.slice(0, limit)) {
			const d = node(el("events"), "details");
			node(
				d,
				"summary",
				"#" +
					e.id +
					" · " +
					e.first +
					" → " +
					e.last +
					" · " +
					e.entity +
					" · " +
					e.utc,
			);
			node(d, "pre", JSON.stringify(e.row, null, 2));
			if (e.last === "FP")
				node(
					d,
					"p",
					t(
						"Yetkili işlemi kaynağından doğrula. Dar bir istisnayı yeniden test et.",
						"Confirm legitimate activity and retest a narrow exclusion.",
					),
				);
			if (e.last === "FN")
				node(
					d,
					"p",
					t(
						"Koşulları, eksik alanları ve istisnaları denetle.",
						"Review conditions, missing fields and exclusions.",
					),
				);
		}
	}
	function render(r: Result) {
		result = r;
		set("context", el("guide").textContent || "");
		el("result").hidden = false;
		filter = "";
		limit = 25;
		set(
			"title",
			r.title +
				" · " +
				(training ? t("Eğitim", "Training") : t("Yerel", "Local")),
		);
		const a = r.after,
			b = r.before;
		for (const [label, v] of [
			[t("Kalite", "Quality"), r.quality + "/100"],
			[t("Eşleşme", "Matches"), b.hits + " → " + a.hits],
			["FP", b.fp + " → " + a.fp],
			[t("Alarm", "Alerts"), r.alerts.length],
		])
			node(node(el("stats"), "div", String(label)), "b", String(v));
		set(
			"rate",
			r.events.length +
				" " +
				t("olay", "events") +
				" · Precision " +
				pct(a.tp, a.tp + a.fp) +
				" · Recall " +
				pct(a.tp, a.tp + a.fn) +
				" · FPR " +
				pct(a.fp, a.fp + a.tn) +
				" · " +
				t("Etiketsiz", "Unlabelled") +
				" " +
				a.unlabelled,
		);
		set(
			"impact",
			t(
				"İstisna sonrası kaçan ek zararlı olay",
				"Additional missed positives",
			) +
				" · " +
				(a.fn - b.fn) +
				"\n" +
				t("Bastırılan etiketsiz eşleşme", "Suppressed unlabelled hits") +
				" · " +
				(b.unknown - a.unknown) +
				"\n" +
				t("Pencere dışı (zaman/grup eksik)", "Missing time/group") +
				" · " +
				r.skipped +
				"\n" +
				t(
					"Alarm sayısı sabit UTC pencerelerine dayanır. Gelecekteki hacmi göstermez.",
					"Alerts use fixed UTC buckets. No future volume forecast.",
				),
		);
		el("impact").classList.toggle("warn", a.fn > b.fn);
		for (const [k, n, ok] of r.checks) {
			const d = node(
				el("checks"),
				"div",
				(ok ? "✓ +" : "× 0 / ") + n + "\n" + names[k],
			);
			if (!ok) d.className = "fail";
		}
		set(
			"fields",
			[
				...r.tags,
				...r.fields.map(([k, v]) => k + " · " + v + "/" + r.events.length),
				...r.unused.map((k) => "⚠ " + k),
			].join("\n"),
		);
		for (const x of r.alerts.slice(0, 200))
			node(
				el("alerts"),
				"p",
				x.utc + " · " + x.entity + " · #" + x.ids.join(", "),
			);
		if (r.alerts.length > 200)
			node(el("alerts"), "p", "200 / " + r.alerts.length + " · JSON ↓");
		set(
			"note",
			t(
				"Aktarım istisna sonrası tüm eşleşmeleri, JSON ise tüm kayıtları içerir. Hassas alanları kontrol et.",
				"Transfers include all retained hits. JSON includes all records. Review sensitive fields.",
			),
		);
		events();
		queries(+platform.value);
		heat();
		set("status", t("Yerel test tamamlandı.", "Local test complete."));
		el("status").scrollIntoView({ block: "center" });
	}
	function run(generate = false) {
		invalidate();
		const p = params();
		const w = new Worker(new URL("./detection2.worker.ts", import.meta.url), {
			type: "module",
		});
		worker = w;
		set("status", "…");
		function finish(data?: { result?: Result; error?: string }) {
			w.terminate();
			if (worker !== w) return;
			worker = undefined;
			if (!data?.result) {
				set(
					"status",
					t(
						"Test yapılamadı. Desteklenen işlemler eşitlik, contains, startswith ve endswith. ",
						"Test unavailable. Supported operators are equality, contains, startswith and endswith. ",
					) + (data?.error || "Timeout"),
				);
				return;
			}
			if (generate) {
				field("data").value = data.result.events
					.map((e) => JSON.stringify(e.row))
					.join("\n");
				training = true;
				set(
					"guide",
					t(
						"Sentetik koşul testi. _expected eşleşme beklentisidir.",
						"Synthetic condition test. _expected describes the expected match.",
					),
				);
			}
			render(data.result);
		}
		w.onmessage = (e) => finish(e.data);
		w.onerror = () => finish();
		setTimeout(() => {
			if (worker === w) finish();
		}, 18000);
		w.postMessage({ ...p, generate });
	}
	for (const id of [
		"data",
		"yaml",
		"group",
		"win",
		"min",
		"ex",
		"map",
		"platform",
	]) {
		el(id).oninput = () => {
			invalidate();
			if (id === "data") {
				training = false;
				field("file").value = "";
			}
			if (id === "yaml") set("origin", "");
			if (["data", "yaml"].includes(id)) set("guide", "");
			if (id === "platform") field("map").value = "";
		};
	}
	el("file").onchange = async () => {
		invalidate();
		const id = revision,
			f = field("file").files?.[0];
		if (!f) return;
		field("data").value = "";
		training = false;
		set("guide", "");
		if (f.size > 5000000) {
			set("status", "≤ 5 MB");
			return;
		}
		try {
			const s = await f.text();
			if (id === revision) field("data").value = s;
		} catch {
			set("status", "File error");
		}
	};
	function imported(
		yaml: string,
		input: string,
		demo: boolean,
		source: string,
	) {
		tab("detection2");
		invalidate();
		training = demo;
		field("data").value = input;
		field("yaml").value = yaml;
		field("file").value = field("ex").value = field("map").value = "";
		set("guide", "");
		set("origin", source);
		el("yaml").scrollIntoView({ block: "center" });
	}
	function studio() {
		imported(
			(document.getElementById("yaml") as HTMLInputElement).value,
			(document.getElementById("events") as HTMLInputElement).value,
			document.getElementById("origin")?.textContent === "Demo",
			document.getElementById("origin")!.textContent || "Sigma Studio",
		);
	}
	document.getElementById("studio-d2")!.onclick = el("import").onclick = studio;
	document.getElementById("lab-d2")!.onclick = () =>
		imported(
			(document.getElementById("ea") as HTMLInputElement).value,
			(document.getElementById("einput") as HTMLInputElement).value,
			/^(Örnek|Example)/.test(
				document.getElementById("escenario")?.textContent || "",
			),
			"Detection Lab",
		);
	document.addEventListener("replay-events", (e) => {
		const { items, sample, network, windows, yaml } = (e as CustomEvent).detail;
		imported(
			windows ? yaml : val("yaml").trim() || demos[network ? 2 : 0].yaml,
			JSON.stringify(items),
			sample,
			windows
				? "Windows Logs"
				: network
					? "Network Forensics"
					: "Threat Hunting",
		);
		run();
	});
	demos.forEach((d, i) =>
		btn(el("lessons"), d.id + "\n" + d.name, () => {
			clear(true);
			training = true;
			field("yaml").value = d.yaml;
			field("data").value = d.events.map((x) => JSON.stringify(x)).join("\n");
			set(
				"guide",
				d.note +
					" " +
					t(
						"Beklenen 3 eşleşme, 1 yanlış pozitif ve 1 kaçan olay. İstisnaya şu değeri girip yeniden dene.",
						"Expect 3 hits, 1 false positive and 1 missed positive. Try this exclusion.",
					) +
					' {"User":"svc-lab"}',
			);
			set("origin", "IK Lab · " + (i + 1));
			run();
		}),
	);
	el("run").onclick = () => run();
	el("generate").onclick = () => run(true);
	el("clear").onclick = () => clear();
	el("more").onclick = () => {
		limit += 25;
		events();
	};
	el("export").onclick = () =>
		download(
			"detection-review.json",
			JSON.stringify(
				{
					training,
					origin: el("origin").textContent,
					revision: index.revision,
					params: params(),
					result,
				},
				null,
				2,
			),
		);
	function hits() {
		return (
			result?.events
				.filter((e) => e.active)
				.map((e) =>
					observation(
						"Detection",
						"#" + e.id,
						result!.title + " · " + e.last,
						Object.entries(e.row)
							.filter(([k]) =>
								/^(SourceIp|DestinationIp|QueryName|DestinationHostname|Domain|RemoteIP|RemoteUrl|SHA256|SHA1|MD5|URL|CVE)$/i.test(
									k,
								),
							)
							.map(([, v]) => String(v))
							.filter((v) => normalize(v)),
						e.utc,
						String(e.row.Computer || e.row.DeviceName || ""),
						String(e.row.User || ""),
						result!.tags,
					),
				) || []
		);
	}
	el("soc").onclick = () => {
		const rows = hits();
		if (!rows.length || rows.length > 3000) {
			set("note", "SOC · 1–3000");
			return;
		}
		submit(rows, training);
	};
	el("intel").onclick = () => {
		const items = hits().flatMap((x) =>
			x.values.map((value) => ({ value, source: "Detection", ref: x.ref })),
		);
		if (!items.length || items.length > 5000) {
			set("note", "IOC · 1–5000");
			return;
		}
		transfer(items, training);
	};
	return { activate, clear };
}
