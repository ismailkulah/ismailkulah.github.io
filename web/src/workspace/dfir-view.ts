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
export function setupForensic() {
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
				d.append(b, p);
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
		clearTimeout(timer);
		resetFilters();
		files = [];
		rows = [];
		filtered = [];
		field("file").value = "";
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
	function run(input: File[], example = false) {
		clear();
		demo = example;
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
		w.postMessage(input);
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
	click("json", () =>
		save("json", JSON.stringify({ demo, files, rows: filtered }, null, 2)),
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
	click("print", () => window.print());
}
