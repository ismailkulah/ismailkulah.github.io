import { submit, traces } from "./investigation";
import type { Evidence as IntelItem, Transfer } from "./intel";
import { guides, outcomes } from "./guide";
import { fixture } from "../soc/fixtures";
import { demoFiles, type Trace } from "./dfir";
type Evidence = {
	name: string;
	size: number;
	hash: string;
	i: number;
	skipped?: number;
	error?: string;
};
type Row = Trace & { source: number };
export function setupForensic(transfer: Transfer) {
	const t = (a: string, b: string) =>
		document.documentElement.lang === "tr" ? a : b;
	const el = (id: string) => document.getElementById("f-" + id)!;
	const field = (id: string) => el(id) as HTMLInputElement;
	const put = (id: string, s: string) => (el(id).textContent = s);
	const click = (id: string, fn: () => void) => (el(id).onclick = fn);
	let worker: Worker | undefined,
		timer = 0,
		limit = 60,
		demo = false;
	let files: Evidence[] = [],
		rows: Row[] = [],
		filtered: Row[] = [];
	const label = (i: number) => "[" + (i + 1) + "] " + files[i].name;
	const base = (s: string) => s.split(/[\\/]/).pop()?.toLowerCase() || "";
	function meaning(r: Row) {
		const id = r.fields.EventId || r.fields.EventID || r.kind.split(" · ")[1];
		if (id === "4624")
			return t(
				"Başarılı giriş. Hesap, kaynak IP ve oturum türünü kontrol et.",
				"Successful login. Check account, source IP and logon type.",
			);
		if (id === "4625")
			return t(
				"Başarısız giriş. Aynı IP ve hesapla tekrar olup olmadığına bak.",
				"Failed login. Look for repeated attempts from the same IP and account.",
			);
		if (id === "4688")
			return t(
				"Yeni süreç. Üst süreç ve komut satırını kontrol et.",
				"New process. Check parent and command line.",
			);
		if (r.kind.startsWith("LNK"))
			return t(
				"Kısayol hedefinin zaman bilgisi. Kısayolun açıldığını göstermez.",
				"Target metadata does not establish shortcut execution.",
			);
		if (r.kind.startsWith("USN"))
			return t(
				"Dosya sistemindeki değişiklik. Aynı birimdeki diğer FRN kayıtlarıyla karşılaştır.",
				"Filesystem change. Compare FRNs on the same volume.",
			);
		if (r.kind.startsWith("Recycle"))
			return t(
				"Geri dönüşüm kutusuna taşınma kaydı. Kalıcı silinme anlamına gelmez.",
				"Recycle metadata does not imply permanent deletion.",
			);
		const i = [
			/EVTX/,
			/Prefetch|LastRun|PreviousRun/,
			/Registry/,
			/MFT/,
			/Firefox|Chrome|LastVisit/,
			/Task/,
			/Service/,
			/USB/,
			/YARA/,
			/PCAP/,
		].findIndex((pattern) => pattern.test(r.kind));
		return i < 0
			? t(
					"Alanları kaynağıyla karşılaştır. Tek kayıtla karar verme.",
					"Compare these fields with their source and corroborate them.",
				)
			: t(guides[i][5], guides[i][6]);
	}
	function draw() {
		el("timeline").replaceChildren();
		for (const r of filtered.slice(0, limit)) {
			const d = document.createElement("details"),
				s = document.createElement("summary");
			s.textContent =
				(r.utc || t("Zamansız envanter", "Undated inventory")) +
				" · " +
				r.kind +
				"\n" +
				r.subject +
				"\n" +
				label(r.source) +
				" · " +
				r.ref;
			d.append(s);
			d.ontoggle = () => {
				if (!d.open || d.children.length > 1) return;
				const p = document.createElement("pre");
				p.textContent = JSON.stringify(r.fields, null, 2);
				const b = document.createElement("button");
				b.textContent = t("Dosya adını ara", "Search filename") + " ↗";
				b.onclick = () => {
					resetFilters();
					field("find").value = base(r.subject);
					filter();
				};
				const note = document.createElement("p");
				note.textContent = meaning(r);
				const pin = document.createElement("button");
				pin.textContent = t("Rapora ekle", "Add to report");
				pin.onclick = () => {
					field("notes").value +=
						[r.utc || "—", r.kind, r.subject, label(r.source), r.ref].join(
							" · ",
						) + "\n";
					pin.disabled = true;
					pin.textContent = "✓";
				};
				d.append(note, b, pin, p);
			};
			el("timeline").append(d);
		}
		el("more").hidden = limit >= filtered.length;
	}
	function filter() {
		limit = 60;
		const val = (id: string) => field(id).value;
		const q = val("find").trim().toLowerCase();
		const start = val("from") ? Date.parse(val("from") + "Z") : -Infinity;
		const end = val("to") ? Date.parse(val("to") + "Z") : Infinity;
		filtered = rows.filter(
			(r) =>
				(!val("source") || String(r.source) === val("source")) &&
				(!val("kind") || r.kind === val("kind")) &&
				(!q || JSON.stringify(r).toLowerCase().includes(q)) &&
				((!val("from") && !val("to")) ||
					(r.utc && Date.parse(r.utc) >= start && Date.parse(r.utc) <= end)),
		);
		put(
			"count",
			filtered.length +
				" / " +
				rows.length +
				" · " +
				new Set(filtered.map((r) => r.source)).size +
				t(" kaynak", " sources"),
		);
		chart();
		const links = new Map<string, Set<number>>();
		for (const r of filtered) {
			const key = base(r.subject);
			if (!key || !key.includes(".")) continue;
			const set = links.get(key) || new Set<number>();
			set.add(r.source);
			links.set(key, set);
		}
		const common = [...links]
			.filter(([, v]) => v.size > 1)
			.sort((a, b) => b[1].size - a[1].size)
			.slice(0, 6);
		put(
			"match",
			common.length
				? t(
						"Aynı ad farklı dosyalara ait olabilir. Kaynak sayıları · ",
						"Names can refer to different files. Source counts · ",
					) + common.map(([k, v]) => k + " × " + v.size).join(" · ")
				: "",
		);
		draw();
	}
	function resetFilters() {
		for (const k of ["source", "kind", "find", "from", "to"])
			field(k).value = "";
	}
	function clear() {
		worker?.terminate();
		worker = undefined;
		clearTimeout(timer);
		resetFilters();
		files = [];
		rows = [];
		filtered = [];
		field("file").value = "";
		field("scan").value = "";
		field("id").value = "";
		field("notes").value = "";
		scanRule = "";
		el("bars").replaceChildren();
		el("report").hidden = true;
		for (const k of [
			"state",
			"files",
			"timeline",
			"source",
			"kind",
			"count",
			"match",
		])
			put(k, "");
	}
	function run(input: File[], example = false, rule = "") {
		clear();
		demo = example;
		scanRule = rule;
		if (
			!input.length ||
			input.length > 40 ||
			input.reduce((n, f) => n + f.size, 0) > 33554432
		) {
			put("state", "1–40 · 32 MiB");
			return;
		}
		const w = new Worker(new URL("./dfir.worker.ts", import.meta.url), {
			type: "module",
		});
		worker = w;
		const fail = () => {
			if (w !== worker) return;
			clear();
			put(
				"state",
				t(
					"İşlem tamamlanamadı. Daha küçük bir dosya grubu dene.",
					"Processing failed. Try a smaller batch.",
				),
			);
		};
		w.onerror = fail;
		timer = window.setTimeout(fail, 45000);
		put("state", "SHA-256 …");
		w.onmessage = ({ data }) => {
			if (w !== worker) return;
			if (!data.done) {
				const { rows: list, ...info } = data;
				files.push(info);
				for (const x of list) rows.push({ ...x, source: info.i });
				put("state", files.length + " / " + input.length);
				return;
			}
			clearTimeout(timer);
			w.terminate();
			rows.sort(
				(a, b) => Number(!a.utc) - Number(!b.utc) || a.utc.localeCompare(b.utc),
			);
			const errors = files.filter((f) => f.error).length;
			put(
				"state",
				(demo
					? t("Sentetik vaka", "Sample case")
					: t("Yerel vaka", "Local case")) +
					" · " +
					files.length +
					t(" dosya · Hata ", " files · Errors ") +
					errors +
					t(" · Atlanan ", " · Skipped ") +
					files.reduce((n, f) => n + (f.skipped || 0), 0),
			);
			el("report").hidden = false;
			el("files").parentElement!.toggleAttribute("open", !!errors);
			for (const f of files) {
				const p = document.createElement("pre");
				p.textContent =
					label(f.i) +
					" · " +
					f.size +
					" B\n" +
					f.hash +
					"\n" +
					(f.error || "");
				el("files").append(p);
			}
			for (const k of ["source", "kind"])
				(el(k) as HTMLSelectElement).add(new Option(t("Tümü", "All"), ""));
			for (const f of files)
				(el("source") as HTMLSelectElement).add(
					new Option(label(f.i), String(f.i)),
				);
			for (const k of new Set(rows.map((r) => r.kind)))
				(el("kind") as HTMLSelectElement).add(new Option(k, k));
			filter();
		};
		w.postMessage({ files: input, rule });
	}
	click("clear", clear);
	click("demo", () => run(demoFiles(), true));
	field("file").onchange = () => run(Array.from(field("file").files || []));
	el("drop").ondragover = (e) => e.preventDefault();
	el("drop").ondrop = (e) => {
		e.preventDefault();
		run(Array.from(e.dataTransfer?.files || []));
	};
	for (const k of ["source", "kind", "from", "to", "find"])
		field(k).oninput = filter;
	click("reset", () => {
		resetFilters();
		filter();
	});
	click("more", () => {
		limit += 60;
		draw();
	});
	function save(type: string, body: string) {
		const a = document.createElement("a");
		a.href = URL.createObjectURL(
			new Blob([body], { type: "text/plain;charset=utf-8" }),
		);
		a.download = "forensic-timeline." + type;
		a.click();
		setTimeout(() => URL.revokeObjectURL(a.href), 2000);
	}
	click("win", () => {
		const data = filtered.filter(
			(x) => x.fields.EventID || x.fields.EventId || x.fields.XML,
		);
		if (
			!data.length ||
			data.some(
				(x) => x.fields.XML && +x.fields.XMLLength > x.fields.XML.length,
			)
		) {
			put(
				"state",
				t(
					"Tam EVTX dosyasını Windows Logs ekranında aç.",
					"Open the full EVTX file in Windows Logs.",
				),
			);
			return;
		}
		const xml = data.filter((x) => x.fields.XML);
		if (xml.length && xml.length !== data.length) {
			put(
				"state",
				t("Önce EVTX kaynağını filtrele.", "Filter to the EVTX source first."),
			);
			return;
		}
		document.dispatchEvent(
			new CustomEvent("windows-events", {
				detail: {
					sample: demo,
					text: xml.length
						? "<Events>" + xml.map((x) => x.fields.XML).join("") + "</Events>"
						: JSON.stringify(data.map((x) => ({ _time: x.utc, ...x.fields }))),
				},
			}),
		);
	});
	click("soc", () => submit(traces(filtered, files), demo));
	click("intel", () => {
		const items: IntelItem[] = [];
		for (const i of new Set(filtered.map((r) => r.source)))
			items.push({
				source: "DFIR · " + label(i),
				value: files[i].hash,
				ref: "SHA256",
			});
		for (const r of filtered) {
			const source = "DFIR · " + label(r.source);
			for (const [k, v] of Object.entries(r.fields))
				if (
					/^(url|domain|SourceIp|DestinationIp|ipaddress|sha1|sha256|md5|queryname|remoteip|cve)$/i.test(
						k,
					) &&
					v
				)
					items.push({ source, ref: r.ref + " " + k, value: v });
			if (r.kind.startsWith("PCAP"))
				for (const end of r.subject.split(" → "))
					items.push({ source, ref: r.ref, value: end.split(":")[0] });
			if (["Chrome / Edge", "Firefox"].includes(r.kind))
				items.push({ source, value: r.subject, ref: r.ref });
		}
		transfer(items, demo);
	});
	click("json", () =>
		save(
			"json",
			JSON.stringify({ ...report(), demo, files, rows: filtered }, null, 2),
		),
	);
	click("csv", () =>
		save(
			"csv",
			"\ufeffUTC,Kind,Subject,Source,Record,SHA256\r\n" +
				filtered
					.map((r) =>
						[
							r.utc,
							r.kind,
							r.subject,
							label(r.source),
							r.ref,
							files[r.source].hash,
						]
							.map(
								(s) =>
									'"' +
									(/^[\s=+@-]/.test(s) ? "'" : "") +
									s.replaceAll('"', '""') +
									'"',
							)
							.join(","),
					)
					.join("\r\n"),
		),
	);
	let scanRule = "",
		choice = 0;
	function report() {
		return {
			case: field("id").value,
			notes: field("notes").value,
			generated: new Date().toISOString(),
			rule: scanRule,
			filters: Object.fromEntries(
				["source", "kind", "from", "to", "find"].map((k) => [
					k,
					field(k).value,
				]),
			),
		};
	}
	click("print", () => {
		const paper = el("paper");
		paper.textContent = [
			"FORENSIC LAB 2.0   /   UTC",
			el("state").textContent,
			t("Vaka ve analist", "Case and analyst") + " · " + (report().case || "—"),
			report().generated,
			t("Bulgular ve sınırlar", "Findings and limits") +
				"\n" +
				(report().notes || "—"),
			t("İnceleme kapsamı", "Scope") +
				"\n" +
				el("count").textContent +
				"\n" +
				el("span").textContent,
			JSON.stringify(report().filters),
			scanRule,
			t("Kaynak dosyalar · SHA-256", "Source files · SHA-256"),
			...files.map(
				(f) =>
					label(f.i) + "  " + f.size + " B  " + f.hash + " " + (f.error || ""),
			),
			Math.min(1000, filtered.length) + " / " + filtered.length,
			...filtered
				.slice(0, 1000)
				.map((r) =>
					[r.utc || "—", r.kind, r.subject, label(r.source), r.ref].join("  "),
				),
		].join("\n\n");
		paper.hidden = false;
		window.print();
		paper.hidden = true;
		paper.textContent = "";
	});
	function chart() {
		const a = filtered.filter((x) => x.utc);
		el("bars").replaceChildren();
		put("span", "");
		if (!a.length) return;
		const lo = Date.parse(a[0].utc),
			hi = Date.parse(a[a.length - 1].utc),
			step = Math.max(1000, Math.ceil((hi - lo + 1) / 16000) * 1000);
		put("span", a[0].utc + " → " + a[a.length - 1].utc);
		const bins = Array(Math.floor((hi - lo) / step) + 1).fill(0);
		for (const r of a) bins[Math.floor((Date.parse(r.utc) - lo) / step)]++;
		bins.forEach((n, i) => {
			const b = document.createElement("button"),
				start = lo + i * step;
			b.textContent = String(n);
			b.disabled = !n;
			b.style.height = 28 + (70 * n) / Math.max(...bins) + "px";
			b.title = new Date(start).toISOString() + " · " + n;
			b.setAttribute("aria-label", b.title);
			b.onclick = () => {
				field("from").value = new Date(start).toISOString().slice(0, -1);
				field("to").value = new Date(start + step - 1)
					.toISOString()
					.slice(0, -1);
				filter();
			};
			el("bars").append(b);
		});
	}
	function select(i: number) {
		choice = i;
		const g = guides[i];
		put("question", t(g[1], g[2]));
		put("command", g[3]);
		put("format", g[4]);
		put("explain", t(g[5], g[6]));
		put(
			"expected",
			t("Örnekte ne göreceğim? ", "Expected result · ") +
				t(outcomes[i][0], outcomes[i][1]),
		);
		el("yara").hidden = i !== 8;
		Array.from(el("guides").children).forEach((b, j) =>
			b.setAttribute("aria-pressed", String(i === j)),
		);
		put("copy", t("Komutu kopyala", "Copy command"));
	}
	guides.forEach(([name], i) => {
		const b = document.createElement("button");
		b.textContent = name;
		b.onclick = () => select(i);
		el("guides").append(b);
	});
	select(0);
	click("copy", async () => {
		try {
			await navigator.clipboard.writeText(guides[choice][3]);
			put("copy", "✓");
		} catch {
			put("copy", "Ctrl / ⌘ C");
		}
	});
	function scan(file: File, sample = false) {
		const rule = field("rule").value.trim();
		if (!rule || rule.length > 50000) {
			clear();
			put("state", "YARA-X · 1–50000");
			return;
		}
		run([file], sample, rule);
	}
	field("scan").onchange = () => {
		const f = field("scan").files?.[0];
		if (f) scan(f);
	};
	click("try", () => {
		if (choice === 8) scan(new File([guides[8][7]], "training.bin"), true);
		else if (choice === 9)
			run([new File([fixture("pcap")], "demo.pcap")], true);
		else run([new File([guides[choice][7]], "demo-" + choice + ".csv")], true);
	});
}
