import { submit, logs } from "./investigation";
import catalog from "../detection/index.json";
import { type EventRow, type Hit, hunts, sample } from "./hunt";
import type { Evidence, Transfer } from "./intel";

const stories = [
	[
		"Winword → PowerShell zincirini kullanıcı eylemiyle karşılaştır.",
		"Compare Winword → PowerShell with user activity.",
	],
	[
		"EncodedCommand ve Temp dizinini ayrı ayrı incele.",
		"Review EncodedCommand and the Temp directory separately.",
	],
	[
		"Örnekte kod zararsız bir metin yazdırır. İçerik yalnızca çözülür.",
		"The sample prints a harmless message. Text is decoded only.",
	],
	[
		"mshta.exe geçici dizinden bir dosyaya başvuruyor.",
		"mshta.exe references a file in a temporary folder.",
	],
	[
		"Altı bağlantı arasındaki beş aralık da 60 saniye. Güncelleme servisleri de periyodik olabilir.",
		"Five intervals of 60 seconds. Update agents may also be periodic.",
	],
	[
		"32 karakterlik etiket 4 bit entropiye sahip. CDN kayıtlarını kontrol et.",
		"The 32-character label has 4 bits of entropy. Check CDN activity.",
	],
	[
		"Üç imaj birer defa, notepad.exe üç defa görülür.",
		"Three images occur once, notepad.exe occurs three times.",
	],
	[
		"192.0.2.3 adresinden uzak oturumu önceki başarısız girişlerle karşılaştır.",
		"Compare remote access from 192.0.2.3 with failed logins.",
	],
	[
		"ada hesabında 4 saniyede üç hata. Ardından uzak oturum var.",
		"Three failures in four seconds for ada, then remote access.",
	],
	[
		"files$ için RC4 bileti var. Eski servislerin şifreleme ayarlarını doğrula.",
		"RC4 ticket for files$. Verify legacy service settings.",
	],
	[
		"LabAgent servisini değişiklik kayıtlarıyla karşılaştır.",
		"Check the LabAgent service against approved changes.",
	],
	[
		"198.51.100.5 üzerinde beş farklı port görüldü.",
		"Five distinct ports on 198.51.100.5.",
	],
	[
		"60 MiB aktarım var. Yedekleme işlerini kontrol et.",
		"A 60 MiB transfer. Check backup jobs.",
	],
	[
		"İlk başarısız girişten dosya aktarımına kadar sırayı izle.",
		"Trace events from failed login to transfer.",
	],
	[
		"Phase=baseline işaretli beş eski ölçüm karşılaştırma için kullanılır.",
		"Five earlier records marked Phase=baseline provide the reference.",
	],
	[
		"203.0.113.8 altı kayıtta geçer. Bu adres örnek amaçlıdır.",
		"203.0.113.8 appears six times. This is a documentation address.",
	],
	[
		"Bir ilişkiye tıklayarak dayanak kayıtlarına git. Bağlantılar nedensellik göstermez.",
		"Click an edge for supporting events. Links do not prove causation.",
	],
];
export function setupHunt(transfer: Transfer) {
	const tr = document.documentElement.lang === "tr",
		t = (a: string, b: string) => (tr ? a : b);
	const el = (s: string) => document.getElementById("h-" + s)!;
	const field = (s: string) => el(s) as HTMLInputElement;
	const put = (k: string, s: string) => (el(k).textContent = s);
	const select = el("select") as HTMLSelectElement;
	const btn = (k: string, fn: () => void) => (el(k).onclick = fn);
	const state = (s: string) => put("state", s);
	let events = new Map<string, EventRow>(),
		results: Hit[][] = [],
		mode = 4,
		example = false,
		limit = 40,
		visible: Hit[] = [],
		worker: Worker | undefined,
		timer = 0,
		version = 0;
	function reset() {
		version++;
		clearTimeout(timer);
		worker?.terminate();
		events.clear();
		results = [];
		visible = [];
		el("body").hidden = true;
		for (const k of ["list", "chart", "related"]) el(k).replaceChildren();
		state("");
	}
	function run(demo = false) {
		reset();
		example = demo;
		const raw = field("raw").value,
			watch = field("watch").value;
		if (new Blob([raw]).size > 5000000 || watch.length > 100000)
			return state("5 MB / IOC 100 KB");
		const w = new Worker(new URL("./hunt.worker.ts", import.meta.url), {
			type: "module",
		});
		worker = w;
		state("…");
		timer = window.setTimeout(() => {
			reset();
			state("Timeout");
		}, 15000);
		w.onerror = () => {
			reset();
			state("Worker error");
		};
		w.onmessage = ({ data }) => {
			clearTimeout(timer);
			w.terminate();
			if (data.error) return state(data.error);
			results = data.results;
			for (const row of data.events) events.set(row.row, row);
			el("body").hidden = false;
			state(
				(example ? t("Sentetik", "Synthetic") : t("Yerel veri", "Local data")) +
					" · " +
					events.size +
					t(
						" olay · Sayılar inceleme kayıtlarını gösterir. ATT&CK eşlemeleri araştırma önerisidir.",
						" events · Counts are leads. ATT&CK mappings are hypotheses.",
					),
			);
			show(mode);
		};
		w.postMessage({ raw, watch });
	}
	function related(a: HTMLElement, id: string) {
		if (!id) return;
		const candidates = catalog.rules.filter((r) => r.ids.includes(id));
		for (const r of candidates.slice(0, 4)) {
			const link = document.createElement("a");
			link.textContent = "Sigma · " + r.title + " ↗";
			link.target = "_blank";
			link.rel = "noopener";
			link.href = "#rule-" + encodeURIComponent(r.path);
			a.append(link, document.createElement("br"));
		}
		const link = document.createElement("a");
		link.href =
			"https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
		link.rel = "noreferrer";
		link.target = "_blank";
		link.textContent = id + " · ATT&CK ↗";
		a.append(link);
	}
	function query(i: number) {
		select.selectedIndex = i;
		put("kql", "HuntEvents\n| " + hunts[i][4]);
		el("related").replaceChildren();
		related(el("related"), hunts[i][1]);
		put("copy", t("Kopyala", "Copy"));
	}
	function focus(i: number) {
		limit = Math.max(limit, i + 1);
		renderList();
		const d = el("list").children[i] as HTMLDetailsElement;
		if (d) {
			d.open = true;
			d.scrollIntoView({ block: "center" });
		}
	}
	function renderList() {
		el("list").replaceChildren();
		el("more").hidden = limit >= visible.length;
		for (const x of visible.slice(0, limit)) {
			const d = document.createElement("details"),
				s = document.createElement("summary");
			if (x.level) d.className = "flag";
			s.textContent =
				x.name +
				" · " +
				(x.tech || "") +
				"\n" +
				x.reason.slice(0, 260) +
				"\n#" +
				x.ids.slice(0, 10).join(", ") +
				(x.ids.length > 10 ? " …" : "");
			d.append(s);
			d.ontoggle = () => {
				if (!d.open || d.children.length > 1) return;
				const p = document.createElement("pre");
				p.textContent =
					x.reason +
					"\n" +
					x.ids
						.slice(0, 50)
						.map((id) => JSON.stringify(events.get(id), null, 2))
						.join("\n") +
					(x.ids.length > 50 ? "\n… JSON ↓" : "");
				d.append(p);
				const b = document.createElement("button");
				b.textContent = "Hunt Query ↗";
				b.onclick = () => {
					query(mode);
					(el("query") as HTMLDetailsElement).open = true;
					el("query").scrollIntoView({ block: "center" });
				};
				d.append(b);
				related(d, x.tech);
			};
			el("list").append(d);
		}
	}
	function filter() {
		limit = 40;
		const q = field("filter").value.trim().toLowerCase();
		visible = results[mode].filter(
			(x) =>
				!q ||
				[x.name, x.reason, x.tech, ...x.ids]
					.join(" ")
					.toLowerCase()
					.includes(q) ||
				x.ids.some((id) =>
					JSON.stringify(events.get(id)).toLowerCase().includes(q),
				),
		);
		put(
			"count",
			visible.length +
				" / " +
				results[mode].length +
				(visible.length
					? ""
					: t(
							" · Eşleşme yok. Gerekli alanları ve filtreyi kontrol et.",
							" · No results. Check fields and filter.",
						)),
		);
		const plot = el("chart");
		plot.replaceChildren();
		if (mode === 16 && visible.length) {
			const edges = visible.slice(0, 24).map((x) => x.name.split(" → "));
			const left = [...new Set(edges.map((x) => x[0]))],
				right = [...new Set(edges.map((x) => x[1]))];
			const height = Math.max(140, Math.max(left.length, right.length) * 44);
			const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
			svg.setAttribute("viewBox", "0 0 620 " + height);
			svg.style.minWidth = "510px";
			svg.style.width = "100%";
			const y = (items: string[], item: string) =>
				(height * (items.indexOf(item) + 0.5)) / items.length;
			edges.forEach(([a, b], i) => {
				const path = document.createElementNS(svg.namespaceURI!, "path");
				path.setAttribute(
					"d",
					"M 200 " +
						y(left, a) +
						" C 310 " +
						y(left, a) +
						" 310 " +
						y(right, b) +
						" 420 " +
						y(right, b),
				);
				path.setAttribute("fill", "none");
				path.setAttribute("stroke", "#60dcca");
				path.setAttribute(
					"stroke-width",
					String(4 + Math.min(10, visible[i].ids.length)),
				);
				path.setAttribute("role", "button");
				path.setAttribute("tabindex", "0");
				path.setAttribute("aria-label", visible[i].name);
				path.addEventListener("click", () => focus(i));
				path.addEventListener("keydown", (e) => {
					if ((e as KeyboardEvent).key === "Enter") focus(i);
				});
				svg.append(path);
			});
			for (const side of [left, right])
				for (const name of side) {
					const text = document.createElementNS(svg.namespaceURI!, "text");
					text.setAttribute("fill", "#e3f6ff");
					text.setAttribute("x", side === left ? "192" : "428");
					text.setAttribute("y", String(y(side, name) + 5));
					text.setAttribute("text-anchor", side === left ? "end" : "start");
					text.textContent = name.length > 21 ? name.slice(0, 19) + "…" : name;
					svg.append(text);
				}
			plot.append(svg);
			renderList();
			return;
		}
		const max = Math.max(1, ...visible.slice(0, 48).map((x) => x.ids.length));
		visible.slice(0, 48).forEach((x, i) => {
			const b = document.createElement("button");
			b.title = x.name + " · " + x.ids.length;
			b.setAttribute("aria-label", b.title);
			if (mode === 16 || mode === 0) {
				b.className = "edge";
				b.textContent = x.name + " × " + x.ids.length;
			} else {
				b.style.height = 12 + (48 * x.ids.length) / max + "px";
				if (x.level) b.style.background = "#ffbc78";
			}
			b.onclick = () => focus(i);
			plot.append(b);
		});
		renderList();
	}
	function show(i: number) {
		mode = i;
		field("filter").value = "";
		Array.from(el("nav").children).forEach((b, j) => {
			b.setAttribute("aria-pressed", String(j === i));
			b.lastElementChild!.textContent = String(results[j].length);
		});
		put(
			"code",
			"HUNT / " + String(i + 1).padStart(2, "0") + "　" + hunts[i][1],
		);
		put("title", hunts[i][0]);
		put("method", hunts[i][tr ? 2 : 3]);
		put("story", example ? stories[i][tr ? 0 : 1] : "");
		el("story").hidden = !example;
		query(i);
		filter();
	}
	hunts.forEach(([name, id], i) => {
		const b = document.createElement("button");
		b.textContent = name;
		b.append(document.createElement("b"));
		b.onclick = () => show(i);
		el("nav").append(b);
		select.add(new Option(name + " · " + id));
	});
	select.onchange = () => query(select.selectedIndex);
	btn("copy", async () => {
		try {
			await navigator.clipboard.writeText(el("kql").textContent || "");
			put("copy", "✓");
		} catch {
			put("copy", "⌘ C");
		}
	});
	btn("more", () => {
		limit += 40;
		renderList();
	});
	field("filter").oninput = () => {
		if (results.length) filter();
	};
	function save(ext: string, body: string) {
		const a = document.createElement("a");
		a.href = URL.createObjectURL(
			new Blob([body], { type: "text/plain;charset=utf-8" }),
		);
		a.download = "hunt-" + mode + "." + ext;
		a.click();
		setTimeout(() => URL.revokeObjectURL(a.href), 1000);
	}
	btn("json", () =>
		save(
			"json",
			JSON.stringify(
				{
					hunt: hunts[mode][0],
					example,
					findings: visible,
					events: [...new Set(visible.flatMap((x) => x.ids))].map((id) =>
						events.get(id),
					),
				},
				null,
				2,
			),
		),
	);
	btn("csv", () =>
		save(
			"csv",
			"\ufeffname,reason,technique,rows\r\n" +
				visible
					.map((x) =>
						[x.name, x.reason, x.tech, x.ids.join(" ")]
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
		),
	);
	btn("print", () => {
		const saved = limit;
		limit = Math.min(1000, visible.length);
		renderList();
		if (visible.length > limit) put("count", "1–1000 / " + visible.length);
		window.print();
		limit = saved;
		filter();
	});
	btn("d2", () =>
		document.dispatchEvent(
			new CustomEvent("replay-events", {
				detail: {
					network: false,
					sample: example,
					items: [...new Set(visible.flatMap((x) => x.ids))].map(
						(id) => events.get(id)!,
					),
				},
			}),
		),
	);
	btn("soc", () =>
		submit(
			logs(
				[...new Set(visible.flatMap((x) => x.ids))].map(
					(id) => events.get(id)!,
				),
				"Threat Hunting",
				visible,
			),
			example,
		),
	);
	btn("intel", () => {
		const items: Evidence[] = [];
		for (const id of new Set(visible.flatMap((x) => x.ids))) {
			const row = events.get(id)!;
			for (const k of [
				"SourceIp",
				"DestinationIp",
				"QueryName",
				"Domain",
				"SHA256",
				"URL",
				"MD5",
				"SHA1",
			]) {
				if (row[k])
					items.push({
						value: row[k],
						source: "Hunt · " + (row.Computer || "?"),
						ref: "#" + id + " " + k,
					});
			}
		}
		if (!items.length)
			return state(
				t(
					"Bu bulgularda gösterge yok. Zaman çizelgesini dene.",
					"No indicators here. Try the timeline.",
				),
			);
		transfer(items, example);
	});
	btn("run", () => run(example && field("raw").value === sample()));
	btn("clear", () => {
		reset();
		for (const k of ["file", "raw", "watch", "filter"]) field(k).value = "";
		(el("editor") as HTMLDetailsElement).open = true;
	});
	function demo() {
		field("file").value = "";
		field("raw").value = sample();
		field("watch").value = "203.0.113.8";
		run(true);
	}
	btn("demo", demo);
	field("raw").oninput = field("watch").oninput = reset;
	field("file").onchange = async () => {
		const f = field("file").files?.[0];
		if (!f) return;
		reset();
		const n = version;
		field("raw").value = "";
		if (example) field("watch").value = "";
		if (f.size > 5000000) return state("5 MB");
		try {
			const s = await f.text();
			if (n === version) {
				field("raw").value = s;
				run();
			}
		} catch {
			state("File error");
		}
	};
	let started = false;
	document.addEventListener("intel-watch", (event) => {
		const d = (event as CustomEvent<{ values: string[]; sample: boolean }>)
			.detail;
		started = true;
		const editor = el("editor") as HTMLDetailsElement;
		editor.open = true;
		editor.scrollIntoView();
		if (
			d.sample &&
			(field("raw").value || field("watch").value) &&
			field("raw").value !== sample()
		) {
			state(
				t(
					"Gerçek günlükleri korumak için örnek aktarılmadı. Önce örnek olayları yükle.",
					"Sample not imported over your logs. Load the demo first.",
				),
			);
			return;
		}
		if (!d.sample && field("raw").value === sample()) {
			field("raw").value = "";
			field("watch").value = "";
		}
		if (d.sample) field("raw").value = sample();
		const prior = d.sample
			? []
			: field("watch")
					.value.split(/[\s,;]+/)
					.filter(Boolean);
		field("watch").value = [...new Set([...prior, ...d.values])].join("\n");
		mode = 15;
		if (field("raw").value.trim()) run(d.sample);
		else {
			reset();
			example = false;
			state(
				t(
					"İzleme listesi hazır. Karşılaştırmak için günlük yükle.",
					"Watchlist ready. Upload logs to compare.",
				),
			);
		}
	});

	function start() {
		if (!started) {
			started = true;
			demo();
		}
	}
	document.querySelector('[data-tab="hunt"]')!.addEventListener("click", start);
	if (location.hash === "#hunt") start();
}
