import { csv } from "../soc/analyze";
const el = (id: string) => document.getElementById(id)!;
const id = el("lab").dataset.id!;
const t = (tr: string, en: string) =>
	document.documentElement.lang === "tr" ? tr : en;
const files = el("files") as HTMLInputElement,
	paste = el("paste") as HTMLTextAreaElement | null,
	q = el("query") as HTMLInputElement;
const msg = el("notice");
type Row = (string | number)[];
type Report = {
	columns: string[];
	rows: Row[];
	skipped: (number | string)[];
	evidence: { name: string; sha256: string; bytes: number }[];
	total: number;
};
let data: Report | undefined,
	worker: Worker | undefined,
	timer = 0,
	page = 0,
	rows: Row[] = [],
	sample = false;
function reset() {
	worker?.terminate();
	worker = undefined;
	clearTimeout(timer);
	data = undefined;
	rows = [];
	page = 0;
	q.value = "";
	el("result").hidden = true;
	for (const k of ["notice", "stats", "chart", "proof"])
		el(k).replaceChildren();
	document.querySelector("tbody")!.replaceChildren();
}
function clear() {
	reset();
	files.value = "";
	if (paste) paste.value = "";
}
addEventListener("pagehide", clear);
files.onchange = () => {
	reset();
	if (paste) paste.value = "";
};
if (paste)
	paste.oninput = () => {
		reset();
		files.value = "";
	};
el("drop").ondragover = (e) => e.preventDefault();
el("drop").ondrop = (e) => {
	e.preventDefault();
	if (e.dataTransfer) {
		files.files = e.dataTransfer.files;
		files.dispatchEvent(new Event("change"));
	}
};
function render() {
	const body = document.querySelector("tbody")!;
	body.replaceChildren();
	for (const r of rows.slice(page * 50, page * 50 + 50)) {
		const row = body.insertRow();
		for (const c of r) row.insertCell().textContent = String(c);
	}
	el("index").textContent =
		" " +
		(rows.length ? page + 1 : 0) +
		" / " +
		Math.ceil(rows.length / 50) +
		" · " +
		rows.length +
		" ";
	(el("prev") as HTMLButtonElement).disabled = !page;
	(el("next") as HTMLButtonElement).disabled = (page + 1) * 50 >= rows.length;
}
el("prev").onclick = () => {
	page--;
	render();
};
el("next").onclick = () => {
	page++;
	render();
};
q.oninput = () => {
	page = 0;
	rows = data!.rows.filter((r) =>
		r.some((c) => String(c).toLowerCase().includes(q.value.toLowerCase())),
	);
	render();
};
function show(r: Report) {
	data = r;
	rows = r.rows;
	el("result").hidden = false;
	msg.textContent = sample
		? t("Sentetik örnek", "Synthetic example")
		: t("İnceleme tamamlandı", "Analysis complete");
	if (!rows.length)
		msg.textContent += t(
			" · Eşleşme yok. Giriş biçimini kontrol et.",
			" · No matches. Check the input format.",
		);
	for (const [k, n] of [
		[t("Dosya", "Files"), r.evidence.length],
		[t("Sonuç", "Rows"), rows.length],
		[t("Atlanan", "Skipped"), r.skipped.length],
	]) {
		const div = document.createElement("div"),
			b = document.createElement("b");
		b.textContent = String(n);
		div.append(b, String(k));
		el("stats").append(div);
	}
	el("proof").textContent = JSON.stringify(
		{ SHA256: r.evidence, skipped: r.skipped },
		null,
		2,
	);
	const axis =
		(
			{
				manifest: 3,
				pcapng: 4,
				sysmon: 0,
				superline: 1,
				zeek: 0,
				"zeek-http": r.columns.indexOf("status_code"),
				"zeek-dns": r.columns.indexOf("rcode_name"),
				"zeek-tls": 0,
				certs: 2,
				sigma: 1,
				prefetch: 1,
			} as Record<string, number>
		)[id] ?? 0;
	const counts = new Map<string, number>();
	for (const row of rows) {
		const key = String(row[axis]);
		if (key) counts.set(key, (counts.get(key) || 0) + 1);
	}
	for (const [key, n] of [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5)) {
		const button = document.createElement("button");
		button.textContent =
			r.columns[axis] + " · " + key.slice(0, 100) + " × " + n;
		button.style.setProperty("--amount", (100 * n) / rows.length + "%");
		button.onclick = () => {
			q.value = key;
			page = 0;
			rows = r.rows.filter((x) => String(x[axis]) === key);
			render();
		};
		el("chart").append(button);
	}
	const head = document.querySelector("thead")!;
	head.replaceChildren();
	const tr = head.insertRow();
	for (const k of r.columns) {
		const h = document.createElement("th");
		h.textContent = k;
		tr.append(h);
	}
	render();
}
function run(demo: boolean) {
	if (demo) clear();
	else reset();
	sample = demo;
	const selected = paste?.value
		? [new File([paste.value], "input.txt")]
		: Array.from(files.files || []);
	const current = new Worker(new URL("./worker.ts", import.meta.url), {
		type: "module",
	});
	worker = current;
	msg.textContent = t("İşleniyor…", "Processing…");
	function fail() {
		if (current !== worker) return;
		reset();
		msg.textContent = t(
			"İşlem tamamlanamadı. Dosya biçimini, benzersiz adları ve boyutu kontrol et.",
			"Could not process. Check format, unique filenames and size.",
		);
	}
	timer = window.setTimeout(fail, 20000);
	current.onerror = fail;
	current.onmessage = (e) => {
		if (current !== worker) return;
		if (!e.data) return fail();
		current.terminate();
		clearTimeout(timer);
		show(e.data);
	};
	current.postMessage({ id, files: selected, sample });
}
el("go").onclick = () => run(false);
el("demo").onclick = () => run(true);
el("clear").onclick = clear;
for (const fmt of ["csv", "json"])
	el(fmt).onclick = () => {
		if (!data) return;
		const body =
			fmt === "csv"
				? "\ufeff" + csv([data.columns, ...rows])
				: JSON.stringify(
						{ ...data, rows, id, sample, utc: new Date().toISOString() },
						null,
						2,
					);
		const a = document.createElement("a");
		a.download = id + "." + fmt;
		a.href = URL.createObjectURL(
			new Blob([body], {
				type: fmt === "csv" ? "text/csv" : "application/json",
			}),
		);
		a.click();
		setTimeout(() => URL.revokeObjectURL(a.href), 2000);
	};
