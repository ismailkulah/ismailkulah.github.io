import { submit, observation } from "./investigation";
import kev from "./kev.json";
import type { Transfer } from "./intel";
type Entry = {
	id: string;
	score?: number;
	epss?: number;
	cwe: string[];
	products: string[];
	versions: string[];
	links: string[];
	published: string;
	modified: string;
	status: string;
	summary?: string;
	vector?: string;
	source?: string;
	version?: string;
};
type Index = [
	string,
	number | null,
	number | null,
	string[],
	string[],
	string,
	string,
];
type Watch = { id: string; vendor: string; product: string };
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (s: string) => document.getElementById("ar-" + s)!;
const input = (s: string) => el(s) as HTMLInputElement;
const value = (s: string) => input(s).value.trim();
const norm = (s: string) => s.toLowerCase().replaceAll("_", " ");
const pct = (p?: number | null) =>
	p == null ? "—" : (p * 100).toFixed(3) + "%";
const known = new Map(kev.items.map((k) => [k[0], k]));
const base = "/vic-data/";
function node(parent: HTMLElement, tag: string, text = "") {
	const n = document.createElement(tag);
	n.textContent = text;
	parent.append(n);
	return n;
}
function button(parent: HTMLElement, label: string, fn: () => void) {
	const b = node(parent, "button", label);
	b.onclick = fn;
	return b;
}
const store = "vic-watch-v2";
let watches: Watch[] = [],
	chosen: Entry[] = [],
	current: Entry | undefined;
let manifest: Promise<{
	total: number;
	checked: string;
	sizes: Record<string, [number, number]>;
}>;
let abort: AbortController | undefined;
let lookup: (id: string) => void;
export function lookupArchive(id: string) {
	lookup(id);
}
export function setupArchive(
	send: Transfer,
	download: (name: string, text: string) => void,
) {
	const status = (s: string) => (el("status").textContent = s);
	const form = el("form") as HTMLFormElement;
	const fail = () =>
		status(
			t(
				"Veri alınamadı. Yenile ve tekrar dene.",
				"Data unavailable. Reload and retry.",
			),
		);
	manifest = fetch(base + "index.json", { cache: "no-cache" }).then((r) =>
		r.json(),
	);
	manifest
		.then((m) => {
			el("meta").textContent =
				m.total.toLocaleString() +
				" CVE · " +
				m.checked.slice(0, 16).replace("T", " ") +
				" UTC · " +
				(Object.values(m.sizes).reduce((n, x) => n + x[1], 0) / 1e6).toFixed(
					1,
				) +
				t(" MB tüm dizinler", " MB for all indexes");
			for (const y of Object.keys(m.sizes).reverse())
				(el("year") as HTMLSelectElement).add(new Option(y, y));
		})
		.catch(fail);
	async function read(key: string, signal: AbortSignal) {
		const m = await manifest;
		const response = await fetch(
			base + key + ".bin?v=" + encodeURIComponent(m.checked),
			{ signal, redirect: "error" },
		);
		if (!response.ok || !response.body) throw Error();
		return new Response(
			response.body.pipeThrough(new DecompressionStream("gzip")),
		).json();
	}
	function reset() {
		abort?.abort();
		form.reset();
		current = undefined;
		for (const k of ["card", "list", "pages", "status", "note"])
			el(k).replaceChildren();
		el("exports").hidden = !chosen.length;
	}
	try {
		const w = JSON.parse(localStorage.getItem(store) || "[]");
		if (Array.isArray(w))
			watches = w
				.filter(
					(x) =>
						x &&
						[x.id, x.vendor, x.product].every((s) => typeof s === "string"),
				)
				.slice(0, 100);
	} catch {}
	function persist() {
		try {
			localStorage.setItem(store, JSON.stringify(watches));
		} catch {
			status(t("Yalnız bu oturumda saklandı.", "Session only."));
		}
		watchList();
	}
	function watchList() {
		const box = el("watch");
		box.replaceChildren();
		if (!watches.length)
			box.textContent = t(
				"Bir CVE açıp yıldızı seç veya üretici ve ürün filtresini kaydet.",
				"Open a CVE and star it, or save a vendor and product filter.",
			);
		for (const w of watches) {
			const line = node(box, "div");
			button(line, w.id || [w.vendor, w.product].join(" / "), () => {
				reset();
				input("id").value = w.id;
				input("vendor").value = w.vendor;
				input("product").value = w.product;
				search();
			});
			button(line, t("Kaldır", "Remove"), () => {
				watches = watches.filter((x) => x !== w);
				persist();
			});
		}
	}
	function watch(w: Watch) {
		if (
			watches.some(
				(x) =>
					x.id === w.id && x.product === w.product && x.vendor === w.vendor,
			)
		)
			return;
		if (watches.length >= 100) {
			status("100 / 100");
			return;
		}
		watches.push(w);
		persist();
	}
	watchList();
	el("follow").onclick = () => {
		const vendor = value("vendor"),
			product = value("product");
		if (!vendor && !product) {
			status(t("Üretici veya ürün gir.", "Enter vendor or product."));
			return;
		}
		watch({ id: "", vendor, product });
	};
	function scores(r: Entry) {
		return (
			"CVSS " +
			(r.score ?? "—") +
			" · EPSS " +
			pct(r.epss) +
			(known.has(r.id) ? " · KEV" : "")
		);
	}
	function core(parent: HTMLElement, r: Entry) {
		const card = node(parent, "article");
		node(card, "h4", r.id);
		node(card, "strong", scores(r));
		node(
			card,
			"p",
			[r.status, r.cwe.join(", "), r.vector, r.source, r.products.join(" · ")]
				.filter(Boolean)
				.join("\n"),
		);
		const k = known.get(r.id);
		const timeline = [
			r.published.slice(0, 10) + t(" · Yayın", " · Published"),
			r.modified.slice(0, 10) + t(" · Son değişiklik", " · Last modified"),
		];
		if (k) timeline.push(k[4] + " · CISA KEV");
		node(card, "p", timeline.sort().join("\n"));
		if (k) node(card, "p", k[5]);
		return card;
	}
	function compare() {
		const box = el("compare");
		box.replaceChildren();
		if (chosen.length) {
			node(
				box,
				"h4",
				t("Karşılaştırma", "Compare") + " · " + chosen.length + "/3",
			);
			const cols = node(box, "div");
			cols.className = "columns";
			for (const r of chosen) {
				const c = core(cols, r);
				button(c, t("Kaldır", "Remove"), () => {
					chosen = chosen.filter((x) => x !== r);
					compare();
				});
			}
		}
		el("exports").hidden = !current && !chosen.length;
	}
	function detail(r: Entry) {
		current = r;
		const box = el("card");
		box.replaceChildren();
		const c = core(box, r);
		button(c, "★ " + t("İzle", "Watch"), () =>
			watch({ id: r.id, vendor: "", product: "" }),
		);
		button(c, "＋ " + t("Karşılaştır", "Compare"), () => {
			if (chosen.some((x) => x.id === r.id)) return;
			if (chosen.length === 3) {
				status(t("En fazla 3 CVE.", "Maximum 3 CVEs."));
				return;
			}
			chosen.push(r);
			compare();
			el("compare").scrollIntoView();
		});
		button(c, "SOC Investigation →", () =>
			submit(
				[observation("NVD", r.id, "CVSS " + (r.score ?? "—"), [r.id])],
				false,
			),
		);
		button(c, "Threat Intel →", () =>
			send([{ value: r.id, source: "NVD Archive" }], false),
		);
		node(c, "p", r.summary || "—");
		const versions = node(c, "details");
		node(
			versions,
			"summary",
			t("Etkilenen sürümler", "Affected versions") + " · " + r.versions.length,
		);
		node(
			versions,
			"p",
			t(
				"CPE adayları. * sürüm sınırlaması yok anlamına gelir. Platform koşullarını NVD’den doğrula.",
				"CPE candidates. * indicates no version restriction. Verify platform conditions in NVD.",
			) +
				"\n" +
				(r.versions.join("\n") || "—"),
		);
		node(c, "h4", t("Yama ve üretici duyuruları", "Patches and vendor notes"));
		if (!r.links.length)
			node(
				c,
				"p",
				t(
					"Etiketli HTTPS kaynağı yok. NVD referanslarını kontrol et.",
					"No tagged HTTPS advisory. Check NVD references.",
				),
			);
		for (const url of [
			"https://nvd.nist.gov/vuln/detail/" + r.id,
			...r.links,
		]) {
			try {
				const u = new URL(url);
				if (u.protocol !== "https:" || u.username || u.password) continue;
				const a = node(
					c,
					"a",
					u.hostname + u.pathname.slice(0, 90) + " ↗",
				) as HTMLAnchorElement;
				a.href = u.href;
				a.rel = "noopener noreferrer";
				a.target = "_blank";
			} catch {}
		}
		compare();
		box.scrollIntoView({ block: "nearest" });
	}
	function start() {
		abort?.abort();
		abort = new AbortController();
		current = undefined;
		el("card").replaceChildren();
		compare();
		return abort.signal;
	}
	async function exact(id: string) {
		const signal = start();
		status(id + " …");
		try {
			const [, y, n] = id.split("-");
			if (!(await manifest).sizes[y]) {
				if (!signal.aborted) status(t("Yıl bulunamadı.", "Year unavailable."));
				return;
			}
			const entries: Entry[] = await read(
				y + "-" + Math.floor(Number(n) / 500),
				signal,
			);
			if (signal.aborted) return;
			const r = entries.find((x) => x.id === id);
			if (r) {
				status(id);
				detail(r);
			} else status(t("Kayıt yok.", "No record."));
		} catch {
			if (!signal.aborted)
				status(
					t(
						"Kayıt bulunamadı veya paket açılamadı.",
						"Record missing or block unavailable.",
					),
				);
		}
	}
	lookup = (id) => {
		reset();
		input("id").value = id;
		exact(id);
		el("form").scrollIntoView();
	};
	async function search() {
		const id = value("id").toUpperCase();
		el("list").replaceChildren();
		el("pages").replaceChildren();
		if (id) {
			if (!/^CVE-\d{4}-\d{4,12}$/.test(id)) {
				status("CVE-YYYY-NNNN");
				return;
			}
			return exact(id);
		}
		const signal = start(),
			vendor = norm(value("vendor")),
			product = norm(value("product")),
			cwe = value("cwe").replace(/^CWE-/i, ""),
			cv = value("cvss"),
			ep = value("epss"),
			year = value("year");
		if (!year && !cv && !ep && !vendor && !product && !cwe) {
			status(
				t(
					"Bir yıl veya en az bir filtre seç.",
					"Select a year or at least one filter.",
				),
			);
			return;
		}
		const hits: string[] = [];
		try {
			const m = await manifest;
			const years = year ? [year] : Object.keys(m.sizes).reverse();
			for (const y of years) {
				if (signal.aborted) return;
				status(y + " … " + hits.length);
				const index: Index[] = await read(y, signal);
				if (index.length !== m.sizes[y][0]) throw Error();
				for (const [num, s, p, w, products, state, date] of index) {
					if (
						(cv && (s == null || s < +cv)) ||
						(ep && (p == null || p * 100 < +ep)) ||
						(cwe && !w.includes("CWE-" + cwe))
					)
						continue;
					let label = products[0] || "";
					if (product || vendor) {
						const match = products.find((x) => {
							const [a, b] = norm(x).split(" / ");
							return a.includes(vendor) && (b || "").includes(product);
						});
						if (!match) continue;
						label = match;
					}
					hits.push(
						[
							"CVE-" + y + "-" + num,
							state,
							date,
							"CVSS " + (s ?? "—"),
							"EPSS " + pct(p),
							label,
						].join(" · "),
					);
				}
			}
			if (signal.aborted) return;
			function page(n: number) {
				const box = el("list"),
					buttons = el("pages");
				box.replaceChildren();
				buttons.replaceChildren();
				status(
					hits.length +
						" " +
						t("sonuç", "results") +
						" · " +
						(hits.length ? n + 1 : 0) +
						" / " +
						Math.ceil(hits.length / 15),
				);
				for (const line of hits.slice(15 * n, 15 * n + 15))
					button(box, line, () => exact(line.split(" ")[0]));
				if (n) button(buttons, "←", () => page(n - 1));
				if ((n + 1) * 15 < hits.length) button(buttons, "→", () => page(n + 1));
				el("status").scrollIntoView({ block: "nearest" });
			}
			page(0);
		} catch {
			if (!signal.aborted) fail();
		}
	}
	form.onsubmit = (e) => {
		e.preventDefault();
		el("note").textContent = "";
		search();
	};
	el("clear").onclick = reset;
	for (const [id, title, lesson] of [
		[
			"CVE-2014-0160",
			"Heartbleed",
			t(
				"OpenSSL sürüm aralıklarını aç. Sürümünü üretici duyurusundaki düzeltmeyle karşılaştır.",
				"Expand OpenSSL version ranges and verify the fixed release in the advisory.",
			),
		],
		[
			"CVE-2017-0144",
			"MS17-010",
			t(
				"Windows sürümlerini kontrol et. KEV’e eklenme günü ile ilk yayın tarihini karşılaştır.",
				"Check Windows versions and compare publication and KEV dates.",
			),
		],
		[
			"CVE-2021-44228",
			"Log4Shell",
			t(
				"İki kaydı karşılaştırmaya ekle. CVSS önem derecesini, EPSS ise 30 günlük istismar olasılığını gösterir.",
				"Compare two records. CVSS measures severity. EPSS estimates exploitation probability over 30 days.",
			),
		],
	]) {
		button(el("examples"), title, () => {
			lookup(id);
			el("note").textContent = lesson;
		});
	}
	const report = () =>
		[
			...new Set([...(current ? [current] : []), ...chosen].map((r) => r.id)),
		].map((id) => {
			const r = [current, ...chosen].find((x) => x?.id === id)!;
			return { ...r, kev: known.get(id)?.[4] ?? "" };
		});
	el("json").onclick = () =>
		download("vic.json", JSON.stringify(report(), null, 2));
	el("csv").onclick = () => {
		const cell = (s: unknown) =>
			'"' +
			String(s ?? "")
				.replace(/^(\s*[=+@-])/, "'$1")
				.replaceAll('"', '""') +
			'"';
		download(
			"vic.csv",
			"\ufeffCVE,Status,Published,Modified,CVSS,EPSS,CWE,Products,KEV,Versions,Advisories\r\n" +
				report()
					.map((r) =>
						[
							r.id,
							r.status,
							r.published,
							r.modified,
							r.score,
							r.epss,
							r.cwe,
							r.products,
							r.kev,
							r.versions,
							r.links,
						]
							.map(cell)
							.join(","),
					)
					.join("\r\n"),
		);
	};
	el("print").onclick = () => {
		const root = node(document.body, "div");
		root.id = "vic-print";
		node(root, "h1", "Vulnerability Intelligence 2.0");
		for (const r of report()) {
			const c = core(root, r);
			node(c, "p", [r.summary, ...r.versions, ...r.links].join("\n"));
		}
		window.print();
		root.remove();
	};
}
