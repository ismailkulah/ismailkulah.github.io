import { parseAllDocuments } from "yaml";
import history from "./history.json";
import rules from "./rules.json";
import catalog from "../detection/index.json";
import { platforms } from "../detection/engine";
const t = (a: string, b: string) =>
	document.documentElement.lang === "tr" ? a : b;
const modes = ["convert", "tune", "generate", "gap", "correlate", "diff"];
const demos = [
	[
		t(
			"PowerShell sürecini altı üründe ara",
			"Hunt a PowerShell process across six products",
		),
		t(
			"İlk olay eşleşir. İkinci olay normal bir metin düzenleyicidir. Alan eşlemelerini her sorgunun altında kontrol et.",
			"Only row 1 matches. Row 2 is a text editor. Check field mappings for each query.",
		),
	],
	[
		t("Planlı işlerin ürettiği gürültü", "Scheduled job noise"),
		t(
			"Dört başarısız girişten ikisi servis hesabına ait. İstisna sonrası iki eşleşme ve tek alarm beklenir. User değerini ada yaparsan iki gerçek sinyali kaybedersin.",
			"Two of four failures belong to a service. Expect two remaining matches and one alert. Excluding ada loses two malicious events.",
		),
	],
	[
		t("Kural sınırlarını dene", "Probe rule boundaries"),
		t(
			"Bir eşleşen ve bir eşleşmeyen kayıt beklenir. _expected yalnızca kural sonucudur, zararlılık etiketi değildir.",
			"Expect one match and one non-match. _expected describes the rule result, not maliciousness.",
		),
	],
	[
		t("Kapsamdaki eksik teknikleri bul", "Find gaps in coverage"),
		t(
			"Üç hedeften yalnızca PowerShell devrede. İki boşluk beklenir. Alt teknikler ayrı sayılır. Liste, gerçek telemetriyi doğrulamaz.",
			"Only PowerShell is deployed. Expect two gaps. Subtechniques count separately. This inventory does not verify telemetry.",
		),
	],
	[
		t(
			"İki başarısız girişten sonra başarılı giriş",
			"Successful login after two failures",
		),
		t(
			"Beş dakika içinde aynı bilgisayarda iki A ve ardından B gerekir. LAB-01 için tek alarm beklenir. LAB-02’deki başarı ayrı kalır. Alarm sonrası sayaç sıfırlanır.",
			"Two A events followed by B within five minutes on the same host. Expect one LAB-01 alert. LAB-02 is independent. Counts reset on alert.",
		),
	],
	[
		t(
			"Bir filtre eklenince ne değişti?",
			"What changed after adding a filter?",
		),
		t(
			"Yeni sürüm servis hesabını hariç tutar. 3 ve 4 numaralı olaylar artık eşleşmez. Örnek sürümler sentetiktir.",
			"New version excludes a service account. Rows 3 and 4 stop matching. Sample versions are synthetic.",
		),
	],
];
const proc =
	"title: PowerShell process review\ntags: [attack.t1059.001]\nlogsource: {product: windows, category: process_creation}\ndetection:\n  app:\n    Image|endswith: '\\powershell.exe'\n  condition: app";
const auth =
	"title: Login failure\ntags: [attack.t1110]\nlogsource: {product: windows, service: security}\ndetection:\n  login: {EventID: 4625}\n  condition: login";
const records = [0, 1, 2, 3, 4, 5].map((i) => ({
	_time: "2026-01-01T10:0" + i + ":00Z",
	Computer: [2, 3, 4].includes(i) ? "LAB-02" : "LAB-01",
	User: [2, 3].includes(i) ? "svc" : "ada",
	EventID: i >= 4 ? 4624 : 4625,
	_label: [0, 1, 5].includes(i) ? "malicious" : "benign",
}));
const lines = (list: unknown[]) =>
	list.map((x) => JSON.stringify(x)).join("\n");
const ids = (s: string) => [
	...new Set(s.toUpperCase().match(/\bT\d{4}(?:\.\d{3})?\b/g) || []),
];
export function setupLab(open: () => void) {
	const el = (id: string) => document.getElementById(id)!;
	const input = (id: string) => el("e" + id) as HTMLInputElement;
	const val = (id: string) => input(id).value;
	const status = (s: string) => (el("estatus").textContent = s);
	const list = el("elist") as HTMLSelectElement;
	const changes = history.changes as {
		i: number;
		title: string;
		before: string;
	}[];
	el("revisions").textContent =
		(history.from || catalog.revision).slice(0, 8) +
		" → " +
		catalog.revision.slice(0, 8);
	list.add(
		new Option(
			t("Katalog farkları", "Catalog changes") + " · " + changes.length,
			"",
		),
	);
	changes.forEach((c, i) =>
		list.add(
			new Option(
				(c.i < 0 ? "− " : c.before ? "Δ " : "+ ") + c.title,
				String(i),
			),
		),
	);
	let mode = "",
		worker: Worker | undefined,
		timer = 0,
		output: unknown;
	function reset() {
		worker?.terminate();
		clearTimeout(timer);
		el("eresults").replaceChildren();
		status("");
		input("down").disabled = true;
		output = null;
	}
	function card(title: string, body: string) {
		const a = document.createElement("article"),
			b = document.createElement("strong"),
			p = document.createElement("pre");
		b.textContent = title;
		p.textContent = body;
		a.append(b, p);
		el("eresults").append(a);
		return a;
	}
	function finish(data: unknown) {
		output = data;
		input("down").disabled = false;
	}
	function run() {
		reset();
		const d = {
			mode,
			a: val("a"),
			old: val("old"),
			b: mode === "correlate" ? val("b") : "",
			input: val("input"),
			key: val("key"),
			window: val("window"),
			limit: val("limit"),
			exclude: val("exclude"),
		};
		if (mode === "gap") {
			let inventory = val("active");
			if (inventory.length > 100000 || val("target").length > 20000)
				return status("100 KB / 20 KB");
			if (/^(title|tags|detection):/m.test(inventory)) {
				try {
					inventory = parseAllDocuments(inventory)
						.map((doc) => {
							if (doc.errors.length) throw Error();
							const tags = doc.toJS({ maxAliasCount: 0 })?.tags;
							return Array.isArray(tags) ? tags.join(" ") : "";
						})
						.join(" ");
				} catch {
					return status("Sigma YAML ?");
				}
			}
			const active = ids(inventory),
				targets = ids(val("target"));
			if (!targets.length) return status("T1059.001 ?");
			const rows = targets.map((id) => {
				const technique = catalog.matrices
					.flatMap((m) => m.techniques)
					.find((x) => x.id === id);
				const matches = catalog.rules.filter((x) => x.ids.includes(id));
				const covered = active.includes(id);
				const a = card(
					(!technique ? "? " : covered ? "✓ " : "△ ") +
						id +
						" · " +
						(technique?.name || "?"),
					"SigmaHQ · " + matches.length,
				);
				for (const r of matches.slice(0, 3)) {
					const link = document.createElement("a");
					link.href = "#rule-" + encodeURIComponent(r.path);
					link.target = "_blank";
					link.textContent = r.title + " ↗";
					a.append(link, document.createElement("br"));
				}
				return {
					id,
					covered,
					known: !!technique,
					candidates: matches.map((r) => r.path),
				};
			});
			status(
				t("Eksik", "Gaps") +
					" · " +
					rows.filter((x) => x.known && !x.covered).length +
					" / " +
					targets.length +
					" · ? " +
					rows.filter((x) => !x.known).length,
			);
			finish(rows);
			return;
		}
		if (mode === "correlate" && !d.b.trim()) return status("Sigma B ?");
		if (mode === "diff" && (!d.old || !d.a)) {
			if (!list.value)
				return status(t("İki sürüm gerekli", "Two versions required"));
			status(
				d.old ? t("Katalogdan çıkarıldı", "Removed") : t("Yeni kural", "Added"),
			);
			return;
		}
		const w = new Worker(new URL("./engineering.worker.ts", import.meta.url), {
			type: "module",
		});
		worker = w;
		status("…");
		timer = window.setTimeout(() => {
			reset();
			status("Timeout");
		}, 15000);
		w.onerror = () => {
			reset();
			status("Worker error");
		};
		w.onmessage = ({ data: r }) => {
			clearTimeout(timer);
			w.terminate();
			status("");
			if (r.error) return status(r.error);
			finish(r);
			if (r.rows) {
				input("input").value = lines(r.rows);
				status(
					t("Üretilen kontrol kayıtları", "Generated test cases") +
						" · " +
						r.rows.length +
						" / 2",
				);
				for (const o of r.rows)
					card("_expected · " + o._expected, JSON.stringify(o, null, 2));
				if (r.rows.length < 2)
					card(
						"⚠",
						t(
							"Her iki sonuç için de örnek üretilemedi.",
							"Could not generate both outcomes.",
						),
					);
				finish(r.rows);
				return;
			}
			if (r.drafts) {
				status(
					t(
						"Taslak sorgular · Ürün üzerinde çalıştırılmadı. YOUR alanlarını, veri kaynağını ve alan tiplerini doğrula. QRadar özel özellik gerektirebilir.",
						"Query drafts · Not executed on products. Check YOUR placeholders, sources and field types. QRadar may require custom properties.",
					),
				);
				if (r.preview)
					card(
						t("Yerel Sigma eşleşmeleri", "Local Sigma matches"),
						JSON.stringify(r.preview),
					);
				r.drafts.forEach(
					(x: { query: string; mappings: string[][] }, i: number) => {
						const a = card(
							platforms[i],
							x.query +
								"\n\n" +
								x.mappings.map((m) => m.join(" → ")).join("\n"),
						);
						const btn = document.createElement("button");
						btn.textContent = t("Kopyala", "Copy");
						btn.onclick = async () => {
							try {
								await navigator.clipboard.writeText(x.query);
								btn.textContent = "✓";
							} catch {
								btn.textContent = "Ctrl / ⌘ C";
							}
						};
						a.append(btn);
					},
				);
				return;
			}
			if (r.changes) {
				status("Δ " + r.changes.length);
				if (r.impact)
					card(
						t(
							"Eşleşen olay numaralarındaki fark",
							"Change in matched record numbers",
						),
						JSON.stringify(r.impact, null, 2),
					);
				for (const [k, x, y] of r.changes)
					card(
						k,
						"− " +
							JSON.stringify(x, null, 2) +
							"\n+ " +
							JSON.stringify(y, null, 2),
					);
				return;
			}
			status(
				t("Alarm", "Alerts") +
					" · " +
					r.alerts.length +
					"   |   A · " +
					r.stats.hits.length +
					" → " +
					(r.stats.hits.length - r.removed.length),
			);
			card(
				t("İstisna etkisi · olay numaraları", "Exclusion impact · row numbers"),
				t("Çıkarılan A", "Removed A") +
					" · " +
					r.removed.join(", ") +
					"\nFP −" +
					r.fp +
					"   TP −" +
					r.lost +
					"\n" +
					t("Eksik zaman veya grup", "Missing time or group") +
					" · " +
					r.invalid.join(", "),
			);
			for (const a of r.alerts.slice(0, 100))
				card(
					a.entity,
					"A · " + a.ids.join(", ") + (d.b ? " → B · " + a.end : ""),
				);
		};
		w.postMessage(d);
	}
	const buttons = document.querySelectorAll<HTMLButtonElement>("[data-mode]");
	function demo() {
		const i = modes.indexOf(mode);
		list.selectedIndex = 0;
		input("a").value =
			i === 0 || i === 2
				? proc
				: i === 5
					? auth.replace(
							"  condition: login",
							"  service: {User: svc}\n  condition: login and not service",
						)
					: auth;
		input("old").value = auth;
		input("b").value = auth
			.replace("4625", "4624")
			.replace("failure", "success");
		input("input").value =
			i === 0
				? lines(
						["powershell", "notepad"].map((name) => ({
							Image: "C:\\Windows\\" + name + ".exe",
						})),
					)
				: lines(
						i === 4 ? records.filter((_, n) => n !== 3) : records.slice(0, 4),
					);
		input("key").value = "Computer";
		input("window").value = "5";
		input("limit").value = "2";
		input("exclude").value = i === 1 ? '{"User":"svc"}' : "";
		input("target").value = "T1059.001 T1110 T1078";
		input("active").value = "T1059.001";
		run();
	}
	const stored = new Map<string, string[]>();
	const controls = [
		"a",
		"b",
		"key",
		"window",
		"limit",
		"input",
		"exclude",
		"active",
		"target",
		"old",
		"list",
	];
	function select(i: number) {
		if (mode) stored.set(mode, controls.map(val));
		mode = modes[i];
		reset();
		buttons.forEach((b, j) => b.setAttribute("aria-pressed", String(i === j)));
		el("scenario").textContent = t("Örnek · ", "Example · ") + demos[i][0];
		el("expected").textContent = demos[i][1];
		el("gapform").hidden = i !== 3;
		el("primary").hidden = i === 3;
		el("secondary").hidden = i !== 4;
		el("params").hidden = i !== 1 && i !== 4;
		el("versions").hidden = i !== 5;
		el("dataset").hidden = i === 3 || i === 2;
		const prev = stored.get(mode);
		if (prev) controls.forEach((k, j) => (input(k).value = prev[j]));
		else demo();
	}
	buttons.forEach((b, i) => (b.onclick = () => select(i)));
	el("engineering").oninput = reset;
	list.onchange = () => {
		reset();
		if (!list.value) return;
		const r = changes[+list.value];
		input("old").value = r.before;
		input("a").value = rules[r.i] || "";
		input("input").value = "";
		run();
	};
	input("go").onclick = run;
	input("demo").onclick = demo;
	input("down").onclick = () => {
		const a = document.createElement("a");
		a.href = URL.createObjectURL(
			new Blob([JSON.stringify(output, null, 2)], { type: "application/json" }),
		);
		a.download = mode + ".json";
		a.click();
		setTimeout(() => URL.revokeObjectURL(a.href), 1000);
	};
	function load() {
		reset();
		list.selectedIndex = 0;
		const yaml = (el("yaml") as HTMLTextAreaElement).value;
		input("a").value = yaml;
		input("active").value = yaml;
		input("input").value = (el("events") as HTMLTextAreaElement).value;
		input("exclude").value = "";
		if (mode === "correlate") input("b").value = "";
		if (mode === "diff") input("old").value = "";
		status(
			t(
				"Studio verisi alındı. Diğer parametreleri kontrol et.",
				"Imported Studio data. Check remaining inputs.",
			),
		);
	}
	input("import").onclick = load;
	el("tolab").onclick = () => {
		open();
		select(0);
		load();
		run();
	};
	select(0);
}
