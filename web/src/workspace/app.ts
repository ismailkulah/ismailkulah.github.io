import { setupIdentity } from "./identity-view";
import { setupWin } from "./win-view";
import { setupD2 } from "./detection2-view";
import { setupNetwork } from "./network-view";
import { setupMalware } from "./malware-view";
import { setupInvestigation } from "./investigation-view";
import { submit, observation, mailEvidence } from "./investigation";
import { setupForensic } from "./dfir-view";
import { setupHunt } from "./hunt-view";
import { setupLab } from "./engineering";
import index from "../detection/index.json";
import rules from "./rules.json";
import license from "./drl.txt?raw";
import { setupIntel } from "./intel-view";
import type { Evidence } from "./intel";
import { lock, unlock } from "./vault";
const tr = document.documentElement.lang === "tr";
const t = (a: string, b: string) => (tr ? a : b);
const el = (k: string) => document.getElementById(k)!;
const field = (k: string) => el(k) as HTMLInputElement;
const value = (k: string) => field(k).value;
const write = (k: string, s: string) => (el(k).textContent = s);
const click = (k: string, fn: () => void) => (el(k).onclick = fn);
function download(name: string, content: Blob | string) {
	const a = document.createElement("a");
	a.href = URL.createObjectURL(
		typeof content === "string"
			? new Blob([content], { type: "text/plain" })
			: content,
	);
	a.download = name;
	a.click();
	setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
function link(parent: HTMLElement, label: string, url: string) {
	const a = document.createElement("a");
	a.href = url;
	a.target = "_blank";
	a.rel = "noreferrer";
	a.textContent = label + " ↗ ";
	parent.append(a);
}
function detail(k: string, title: string, body: string) {
	const d = document.createElement("details"),
		s = document.createElement("summary"),
		p = document.createElement("pre");
	s.textContent = title;
	p.textContent = body;
	d.append(s, p);
	el(k).append(d);
}
const tabs = document.querySelectorAll<HTMLButtonElement>("[data-tab]");
let vic: Promise<typeof import("./vic")> | undefined;
function openVic(id = "") {
	(vic ??= import("./vic"))
		.then((m) => m.open(id, transfer, download))
		.catch(() => {
			vic = undefined;
			write(
				"vc-state",
				t(
					"Veri yüklenemedi. Sekmeye tekrar bas.",
					"Load failed. Select the tab to retry.",
				),
			);
		});
}
document.addEventListener("open-vic", (e) => {
	tab("vic", (e as CustomEvent<string>).detail);
	el("vic").scrollIntoView();
});
function tab(k: string, id = "") {
	if (k === "detection2") d2.activate();
	if (k === "vic") openVic(id);
	if (
		!location.hash.match(/^#(incident-|intel-)/) &&
		!(k === "studio" && location.hash.startsWith("#rule-"))
	)
		history.replaceState(null, "", "#" + k);
	for (const b of tabs) {
		const name = b.dataset.tab!;
		if (name === k) {
			const group = b.closest("details");
			if (group) group.open = true;
		}
		el(name).hidden = name !== k;
		b.setAttribute("aria-pressed", String(name === k));
	}
}
for (const b of tabs) b.onclick = () => tab(b.dataset.tab!);
function palette() {
	tab("studio");
	field("lookup").focus();
	field("lookup").select();
}
click("palette", palette);
addEventListener("keydown", (e) => {
	if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
		e.preventDefault();
		palette();
	}
});
write("license", license);
const library = el("library") as HTMLSelectElement;
let favorites: string[] = [];
try {
	favorites = JSON.parse(localStorage.getItem("ik-fav") || "[]");
} catch {}
let only = false,
	original = "",
	credit = "",
	worker: Worker | undefined,
	timer = 0;
function invalidate() {
	el("review").hidden = true;
	el("report").onclick = null;
	for (const key of ["summary", "coverage", "examples", "advice"])
		write(key, "");
	worker?.terminate();
	clearTimeout(timer);
	write("state", "");
	write("metrics", "");
	write("testout", "");
	el("testout").hidden = true;
	el("difference").hidden = true;
}
function paint() {
	invalidate();
	write("highlight", "");
	for (const line of value("yaml").split("\n").slice(0, 2000)) {
		const pos = line.indexOf(":");
		if (pos > 0) {
			const s = document.createElement("strong");
			s.textContent = line.slice(0, pos);
			el("highlight").append(s);
		}
		el("highlight").append(line.slice(pos > 0 ? pos : 0) + "\n");
	}
}
function load() {
	const i = Number(library.value),
		r = index.rules[i];
	if (!library.value || !r) return;
	original = rules[i];
	field("yaml").value = original;
	const url =
		"https://github.com/SigmaHQ/sigma/blob/" +
		index.revision +
		"/rules/" +
		r.path;
	credit = r.author + " · DRL 1.1 · " + url;
	write("origin", r.author + " · " + r.level + " · " + r.status + " · ");
	link(el("origin"), "SigmaHQ", url);
	write("fav", favorites.includes(r.path) ? "★" : "☆");
	paint();
}
function search() {
	const q = value("lookup").trim().toLowerCase();
	library.replaceChildren();
	index.rules.forEach((r, i) => {
		if (
			(!only || favorites.includes(r.path)) &&
			[r.title, r.source, ...r.ids, r.author]
				.join(" ")
				.toLowerCase()
				.includes(q)
		)
			library.add(new Option(r.title, String(i)));
	});
	write("number", String(library.length) + " / " + rules.length + " · SigmaHQ");
}
field("lookup").oninput = () => {
	search();
	library.selectedIndex = -1;
};
library.onchange = load;
click("only", () => {
	only = !only;
	el("only").setAttribute("aria-pressed", String(only));
	search();
	library.selectedIndex = -1;
});
click("fav", () => {
	if (!library.value) return;
	const path = index.rules[Number(library.value)].path;
	favorites = favorites.includes(path)
		? favorites.filter((k) => k !== path)
		: [...favorites, path];
	try {
		localStorage.setItem("ik-fav", JSON.stringify(favorites));
	} catch {}
	write("fav", favorites.includes(path) ? "★" : "☆");
});
field("yaml").oninput = paint;
field("events").oninput = invalidate;
field("eventfile").onchange = async () => {
	invalidate();
	const f = field("eventfile").files?.[0];
	field("events").value = "";
	if (f && f.size <= 5000000) field("events").value = await f.text();
	else write("state", "5 MB");
};
function run(test: boolean) {
	invalidate();
	const w = new Worker(new URL("./test.worker.ts", import.meta.url), {
		type: "module",
	});
	worker = w;
	const fail = () => {
		w.terminate();
		write("state", t("Test tamamlanamadı", "Test failed"));
	};
	timer = window.setTimeout(fail, 15000);
	w.onerror = fail;
	w.onmessage = ({ data: d }) => {
		clearTimeout(timer);
		w.terminate();
		if (d.error) {
			write(
				"state",
				t(
					"Geçersiz veya desteklenmeyen koşul · ",
					"Invalid or unsupported · ",
				) + d.error,
			);
			return;
		}
		write("state", d.title + " · " + (d.author || "") + " · " + credit);
		el("review").hidden = false;
		const card = (key: string, label: string, body: string) => {
			const a = document.createElement("article"),
				b = document.createElement("strong");
			b.textContent = label;
			a.append(b, body || "—");
			el(key).append(a);
			return a;
		};
		card(
			"summary",
			t("Log kaynağı", "Log source"),
			Object.entries(d.source)
				.map(([k, v]) => k + " · " + v)
				.join("\n"),
		);
		card(
			"summary",
			"ATT&CK · " + (d.level || "—") + " / " + (d.status || "—"),
			d.tags.join(", "),
		);
		card("summary", t("Koşul", "Condition"), d.condition);
		card(
			"summary",
			t("Olası yanlış pozitifler", "Possible false positives"),
			[d.exceptions].flat().join("\n"),
		);
		const warnings: string[] = [];
		if (d.unused.length)
			warnings.push(
				t("Koşulda kullanılmıyor", "Unused selections") +
					" · " +
					d.unused.join(", "),
			);
		if (!d.tags.length)
			warnings.push(
				t("ATT&CK teknik etiketi eksik", "Missing ATT&CK technique"),
			);
		if (!d.source.category && !d.source.service)
			warnings.push(
				t(
					"Log kategorisi veya servis belirtilmemiş",
					"No log category or service specified",
				),
			);
		if (!d.stats)
			card(
				"coverage",
				t("Başvurulan alanlar", "Referenced fields"),
				d.fields.join(" · "),
			);
		el("examples").parentElement!.hidden = !d.stats;
		if (d.stats) {
			const r = d.stats;
			const pct = (n: number | null) =>
				n === null ? "—" : (100 * n).toFixed(1) + "%";
			card(
				"summary",
				t("Etiketli veride başarı", "Labelled results"),
				"Precision " + pct(r.precision) + " · Recall " + pct(r.recall),
			);
			if (r.unlabelled)
				warnings.push(
					t(
						"Etiketsiz olaylar başarı hesabına katılmadı",
						"Unlabelled events excluded from precision and recall",
					),
				);
			if (r.missing.length)
				warnings.push(
					t(
						"Boş alanlar sonucu etkileyebilir. Alan eşlemesini kontrol et.",
						"Empty fields can affect results. Check mappings.",
					),
				);
			for (const { field, count } of r.coverage) {
				const a = card(
					"coverage",
					field,
					count +
						" / " +
						r.total +
						" · " +
						pct(count / r.total) +
						t(" dolu", " populated"),
				);
				const bar = document.createElement("progress");
				bar.max = r.total;
				bar.value = count;
				bar.setAttribute("aria-label", field);
				a.append(bar);
			}
			write(
				"examples",
				["fp", "fn", "tp"]
					.map(
						(k) =>
							k.toUpperCase() +
							" · " +
							(r.examples[k].slice(0, 100).join(", ") || "—") +
							(r.examples[k].length > 100 ? " …" : ""),
					)
					.join("\n"),
			);
		}
		write("advice", warnings.map((x) => "△ " + x).join("\n"));
		click("report", () =>
			download(
				"detection-review.json",
				JSON.stringify(
					{ ...d, warnings, origin: credit, revision: index.revision },
					null,
					2,
				),
			),
		);
		if (d.stats) {
			const r = d.stats;
			for (const s of [
				"Σ " + r.total,
				t("Eşleşme ", "Matches ") + r.hits.length,
				"TP " + r.tp,
				"FP " + r.fp,
				"TN " + r.tn,
				"FN " + r.fn,
				t("Etiketsiz ", "Unlabelled ") + r.unlabelled,
			]) {
				const span = document.createElement("span");
				span.textContent = s;
				el("metrics").append(span);
			}
		}
		el("testout").hidden = false;
		write(
			"testout",
			(d.stats
				? "# " +
					d.stats.hits.slice(0, 100).join(", ") +
					"\n" +
					t("Eksik alanlar", "Missing fields") +
					" · " +
					d.stats.missing.join(", ") +
					"\n"
				: "") +
				"Fields · " +
				d.fields.join(", ") +
				"\n\nKQL\n| where " +
				d.kql +
				"\n\nSPL\n| where " +
				d.spl,
		);
	};
	w.postMessage({ text: value("yaml"), events: test ? value("events") : "" });
}
click("run", () =>
	value("events").trim() ? run(true) : write("state", "JSONL / JSON?"),
);
click("validate", () => run(false));
click("save", () =>
	download(
		"detection.yml",
		(credit
			? "# " +
				credit +
				"\n# https://github.com/SigmaHQ/Detection-Rule-License\n"
			: "") + value("yaml"),
	),
);
click("diff", () => {
	const a = original.split("\n"),
		b = value("yaml").split("\n");
	el("difference").hidden = false;
	write(
		"difference",
		Array.from({ length: Math.max(a.length, b.length) }, (_, i) =>
			a[i] === b[i]
				? ""
				: i + 1 + " − " + (a[i] || "") + "\n  + " + (b[i] || "") + "\n",
		).join("") || "=",
	);
});
click("sample", () => {
	library.selectedIndex = -1;
	original = credit = "";
	write("origin", "Demo");
	field("yaml").value =
		"title: Repeated audit review\nlogsource:\n  product: windows\ndetection:\n  failed:\n    EventID: 4625\n  service:\n    User|startswith: svc-\n  condition: failed and not service";
	field("events").value =
		'{"EventID":4625,"User":"demo","_label":"malicious"}\n{"EventID":4625,"User":"svc-a","_label":"benign"}\n{"EventID":4625,"User":"guest","_label":"benign"}';
	paint();
	run(true);
});
click("wipe", () => {
	field("events").value = field("eventfile").value = "";
	invalidate();
});
let technique = "";
function matrix() {
	const m = index.matrices[(el("domain") as HTMLSelectElement).selectedIndex];
	write("grid", "");
	write("context", "");
	technique = "";
	const tags = new Set(index.rules.flatMap((r) => r.ids));
	const list = m.techniques.map((x) => ({
		techniqueID: x.id,
		score: [x.id, ...x.aliases].some((k) => tags.has(k)) ? 1 : 0,
	}));
	for (const tactic of m.tactics) {
		const col = document.createElement("div"),
			h = document.createElement("b");
		h.textContent = tactic.name;
		col.append(h);
		m.techniques.forEach((x, i) => {
			if (!x.phases.includes(tactic.key)) return;
			const b = document.createElement("button");
			b.textContent = x.id + " · " + x.name;
			if (list[i].score) b.className = "mapped";
			b.onclick = () => {
				technique = [x.id, ...x.aliases].find((k) => tags.has(k)) || x.id;
				write("context", x.id + " · " + x.summary + " ");
				link(
					el("context"),
					"MITRE",
					"https://attack.mitre.org/techniques/" + x.id.replace(".", "/") + "/",
				);
				for (const group of [
					"course-of-action",
					"intrusion-set",
					"malware",
					"tool",
				]) {
					const r = x.links.filter((a) => a[0] === group);
					if (r.length)
						detail(
							"context",
							group + " · " + r.length,
							r.map((a) => a[2] + " " + a[1]).join("\n"),
						);
				}
				detail(
					"context",
					"Analytics",
					x.analytics
						.map((a) => a.summary + "\n" + a.logs.join(", "))
						.join("\n"),
				);
				el("context").scrollIntoView({ block: "nearest" });
			};
			col.append(b);
		});
		el("grid").append(col);
	}
	click("layer", () =>
		download(
			m.domain + ".json",
			JSON.stringify(
				{
					name: "Sigma reference coverage",
					domain: m.domain + "-attack",
					versions: {
						attack: m.version.split(".")[0],
						layer: "4.5",
						navigator: "5.1.0",
					},
					techniques: list,
					gradient: {
						colors: ["#cccccc", "#7862ee"],
						minValue: 0,
						maxValue: 1,
					},
				},
				null,
				2,
			),
		),
	);
}
el("domain").onchange = matrix;
click("rulelink", () => {
	if (technique) {
		only = false;
		field("lookup").value = technique;
		search();
		if (library.length) load();
		tab("studio");
	}
});
const transfer = setupIntel(tab, download);
const clearIdentity = setupIdentity(tab, transfer, download);
const clearWin = setupWin(transfer, download, tab);
const d2 = setupD2(tab, transfer, download);
const clearNetwork = setupNetwork(transfer, download);
const clearMalware = setupMalware(transfer, download);
const clearInvestigation = setupInvestigation(tab, transfer, download, (id) => {
	only = false;
	field("lookup").value = id;
	search();
	if (library.length) load();
	tab("studio");
});
let report: Record<string, unknown> = {},
	caseworker: Worker | undefined;
function display() {
	write("case-results", "");
	if (Array.isArray(report.candidateTechniques))
		for (const id of report.candidateTechniques) {
			const btn = document.createElement("button");
			btn.textContent =
				t("İnceleme adayı · ", "Candidate · ") + id + " → Sigma";
			btn.onclick = () => {
				only = false;
				field("lookup").value = id;
				search();
				if (library.length) load();
				tab("studio");
			};
			el("case-results").append(btn);
		}
	if (Array.isArray(report.iocs) && report.iocs.length) {
		const btn = document.createElement("button");
		btn.id = "case-intel";
		btn.textContent =
			t("Vaka göstergelerini aktar", "Transfer case indicators") + " → Intel";
		btn.onclick = () => {
			const items: Evidence[] = [];
			for (const x of report.iocs as { value: string; files: string[] }[]) {
				if (!/^(IPv[46]|URL|DNS|SHA-256|SHA-1|MD5) /.test(x.value)) continue;
				for (const file of x.files)
					items.push({
						source: "Case · " + file,
						value: x.value.split(" ")[1],
					});
			}
			transfer(items, !!report.training);
		};
		el("case-results").append(btn);
		const soc = document.createElement("button");
		soc.textContent = "SOC Investigation →";
		soc.id = "case-soc";
		soc.onclick = () => {
			const rows = (
				report.iocs as { value: string; files: string[] }[]
			).flatMap((x) =>
				x.files.map((f) =>
					observation(
						"Case",
						f,
						"IOC",
						[x.value.replace(/^\S+ /, "")],
						"",
						"",
						"",
						/\.(eml|msg)$/i.test(f) && Array.isArray(report.candidateTechniques)
							? report.candidateTechniques
							: [],
					),
				),
			);
			if (Array.isArray(report.timeline))
				for (const [utc, ref] of report.timeline)
					rows.push(observation("Case", ref, "Timeline", [], utc));
			submit(rows, !!report.training);
		};
		el("case-results").append(soc);
	}
	for (const [k, v] of Object.entries(report))
		detail(
			"case-results",
			k + " · " + (Array.isArray(v) ? v.length : ""),
			JSON.stringify(v, null, 2),
		);
}
function investigate(demo: boolean) {
	caseworker?.terminate();
	report = {};
	display();
	const files = demo
		? [
				new File(
					["From: demo@example.org\nSubject: Alert\n\nhttps://example.org/"],
					"demo.eml",
				),
				new File(["2026-12-17T09:00:00Z example.org"], "events.log"),
			]
		: Array.from(field("artifacts").files || []);
	const w = new Worker(new URL("./case.worker.ts", import.meta.url), {
		type: "module",
	});
	caseworker = w;
	write("case-state", "…");
	const fail = () => {
		if (caseworker === w) {
			w.terminate();
			write(
				"case-state",
				t("Boyutu ve biçimi kontrol et", "Check size and format"),
			);
		}
	};
	const timeout = setTimeout(fail, 25000);
	w.onerror = fail;
	w.onmessage = (e) => {
		clearTimeout(timeout);
		if (!e.data) return fail();
		report = e.data;
		report.training = demo;
		display();
		write("case-state", demo ? "Demo" : "✓");
		w.terminate();
	};
	w.postMessage({ files, tr });
}
click("case-demo", () => investigate(true));
click("investigate", () => investigate(false));
click("report", () =>
	download(
		"case.json",
		JSON.stringify({ report, notes: value("notes") }, null, 2),
	),
);
click("printcase", () => {
	for (const d of document.querySelectorAll<HTMLDetailsElement>(
		"#case-results details",
	))
		d.open = true;
	print();
});
click("tovault", () => tab("vault"));
click("seal", async () => {
	try {
		download(
			"case.ikv",
			await lock(
				value("secret"),
				JSON.stringify({
					report,
					notes: value("notes"),
					yaml: value("yaml"),
					credit,
				}),
			),
		);
		write("vaultstate", "✓");
	} catch {
		write("vaultstate", t("En az 14 karakter", "Minimum 14 characters"));
	} finally {
		field("secret").value = "";
	}
});
click("openvault", async () => {
	try {
		const f = field("sealed").files![0];
		const data = JSON.parse(
			await unlock(value("secret"), await f.arrayBuffer()),
		);
		forget();
		report = data.report;
		field("notes").value = data.notes;
		field("yaml").value = data.yaml;
		credit = data.credit;
		original = data.yaml;
		library.selectedIndex = -1;
		write("origin", credit);
		paint();
		display();
		write("vaultstate", "✓");
		tab("case");
	} catch {
		write(
			"vaultstate",
			t("Dosya veya parola hatalı", "Invalid file or password"),
		);
	} finally {
		field("secret").value = "";
	}
});
function forget() {
	clearNetwork();
	clearMalware();
	clearInvestigation();
	el("f-clear").click();
	caseworker?.terminate();
	invalidate();
	for (const f of document.querySelectorAll<HTMLInputElement>(
		"#desk input,#desk textarea",
	))
		f.value = "";
	clearIdentity();
	clearWin();
	d2.clear();
	const training = el("f-rule") as HTMLTextAreaElement;
	training.value = training.defaultValue;
	report = {};
	display();
	write("highlight", "");
	write("difference", "");
	el("ti-clear").click();
	write("case-state", "");
}
click("forget", () => {
	forget();
	location.reload();
});
addEventListener("pagehide", forget);
search();
load();
matrix();
const hash = location.hash.slice(1);
if (hash.startsWith("rule-")) {
	const i = index.rules.findIndex(
		(r) => r.path === decodeURIComponent(hash.slice(5)),
	);
	if (i >= 0) {
		library.value = String(i);
		load();
	}
}
setupForensic(transfer);
setupHunt(transfer);
setupLab(() => tab("engineering"));
tab(
	[
		"forensic",
		"hunt",
		"engineering",
		"case",
		"intel",
		"vic",
		"investigation",
		"malware",
		"networklab",
		"detection2",
		"winlog",
		"identity",
		"vault",
		"matrix",
	].includes(hash)
		? hash
		: "studio",
);

if (/^incident-[a-f0-9-]{36}$/.test(hash)) {
	tab("investigation");
	history.replaceState(null, "", "#investigation");
	const channel = new BroadcastChannel(hash);
	const timer = setTimeout(() => {
		channel.close();
		write("ic-status", t("Aktarım süresi doldu.", "Transfer expired."));
	}, 30000);
	channel.onmessage = ({ data }) => {
		if (!Array.isArray(data?.items)) return;
		const row = mailEvidence({ ...data.mail, indicators: data.items });
		clearTimeout(timer);
		submit([row], !!data.sample);
		channel.postMessage("received");
		channel.close();
	};
	channel.postMessage("ready");
}
if (/^intel-[a-f0-9-]{36}$/.test(hash)) {
	tab("intel");
	history.replaceState(null, "", "#intel");
	const channel = new BroadcastChannel(hash);
	write(
		"ti-state",
		t("Phishing Analyzer bekleniyor…", "Waiting for Phishing Analyzer…"),
	);
	const deadline = setTimeout(() => {
		channel.close();
		write(
			"ti-state",
			t(
				"Aktarım süresi doldu. Mail ekranından tekrar dene.",
				"Transfer expired. Retry from the mail screen.",
			),
		);
	}, 30000);
	channel.onmessage = ({ data }) => {
		if (!Array.isArray(data?.items)) return;
		clearTimeout(deadline);
		transfer(data.items, !!data.sample);
		channel.postMessage("received");
		channel.close();
	};
	channel.postMessage("ready");
}
