import { setupArchive, lookupArchive } from "./archive";
import raw from "./vic.txt?raw";
import kev from "./kev.json";
import epss from "./epss.json";
import type { Transfer } from "./intel";
type CVE = {
	id: string;
	published?: string;
	modified?: string;
	score?: number;
	products: string[];
	epss?: number;
	summary?: string;
	vector?: string;
	version?: string;
	source?: string;
	status?: string;
};
const data = JSON.parse(raw) as {
	checked: string;
	dates: { modified: string };
	items: CVE[];
};
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (s: string) => document.getElementById("vc-" + s)!;
const field = (s: string) => el(s) as HTMLInputElement;
const catalog = new Map(kev.items.map((k) => [k[0], k]));
const rows = data.items.map((x) => {
	const k = catalog.get(x.id);
	const products = [
		...new Set([...(k ? [k[1] + " / " + k[2]] : []), ...x.products]),
	];
	return {
		...x,
		products,
		k,
		search: [x.id, ...products, k?.[3], x.summary].join(" ").toLowerCase(),
	};
});
type Row = (typeof rows)[number];
const recent = rows
	.filter((r) => r.k)
	.sort((a, b) => b.k![4].localeCompare(a.k![4]));
const time = (s?: string) => (s ? Date.parse(s + "Z") : 0);
const day = 86400000;
const pct = (n?: number) => (n == null ? "—" : (n * 100).toFixed(3) + "%");
const stamp = (s?: string) =>
	s ? s.slice(0, 16).replace("T", " ") + " UTC" : "—";
function button(where: HTMLElement, label: string, fn: () => void) {
	const b = document.createElement("button");
	b.textContent = label;
	b.onclick = fn;
	where.append(b);
	return b;
}
let ready = false,
	found: Row[] = [],
	page = 0;
const size = 20;
let send: Transfer;
function date(r: Row) {
	return field("date").value === "kev"
		? r.k?.[4]
		: field("date").value === "mod"
			? r.modified
			: r.published;
}
function render(expand = false) {
	const box = el("list");
	box.replaceChildren();
	el("count").textContent =
		found.length +
		" " +
		t("kayıt", "records") +
		" · " +
		(found.length ? page + 1 : 0) +
		" / " +
		Math.ceil(found.length / size);
	field("prev").disabled = !page;
	field("next").disabled = (page + 1) * size >= found.length;
	field("json").disabled = !found.length;
	if (!found.length)
		box.textContent = t(
			"Bu kapsamda eşleşme yok. Tarih ve ürün filtresini kontrol et.",
			"No result in scope. Check date and product filters.",
		);
	for (const r of found.slice(page * size, (page + 1) * size)) {
		const d = document.createElement("details"),
			s = document.createElement("summary"),
			p = document.createElement("p"),
			a = document.createElement("a");
		d.open = expand && found.length === 1;
		const k = r.k;
		for (const [tag, value] of [
			["strong", "＋ " + r.id + (k ? "　◆ KEV" : "")],
			[
				r.score != null && r.score >= 9 ? "b" : "span",
				"CVSS " + (r.score ?? "—") + " · EPSS " + pct(r.epss),
			],
			["span", r.products[0] || r.summary?.slice(0, 92) || "—"],
			["span", date(r)?.slice(0, 10) || "—"],
		]) {
			const n = document.createElement(tag);
			n.textContent = value;
			s.append(n);
		}
		p.textContent = [
			k?.[3],
			r.summary,
			t("Ürünler", "Products") +
				" · " +
				(r.products.join(", ") ||
					t(
						"CPE bilgisi yok. Üretici duyurusunu incele.",
						"No CPE data. Check vendor advisory.",
					)),
			"NVD · " +
				stamp(r.published) +
				" → " +
				stamp(r.modified) +
				" · " +
				(r.status || "—"),
			"CVSS " +
				(r.version || "") +
				" · " +
				(r.vector || "—") +
				" · " +
				(r.source || "—"),
			k
				? "KEV · " + k[4] + " · Ransomware · " + k[6] + "\n" + k[5]
				: t(
						"KEV’de yok. Bu, istismar edilmediğini kanıtlamaz.",
						"Absent from KEV. Exploitation remains possible.",
					),
			t(
				"İlk adım · Ürün ve sürümü envanterde doğrula. Üretici bülteninden etkilenme koşullarını ve yamayı kontrol et.",
				"First step · Match product and version to inventory. Verify affected versions and patch guidance in the advisory.",
			),
			k
				? t(
						"Öncelikli incele. Maruz kalan sistemlerin günlüklerini de kontrol et.",
						"Prioritize triage and review logs on exposed systems.",
					)
				: "",
		]
			.filter(Boolean)
			.join("\n\n");
		a.href = "https://nvd.nist.gov/vuln/detail/" + r.id;
		a.target = "_blank";
		a.rel = "noreferrer";
		a.textContent = "NVD ↗";
		d.append(s, p);
		button(d, "Threat Intel →", () =>
			send([{ value: r.id, source: "Vulnerability Intel" }], false),
		);
		d.append(a);
		box.append(d);
	}
}
function filter(expand = false) {
	const q = field("q").value.trim().toLowerCase(),
		days = +field("days").value,
		key = field("date").value,
		flag = field("filter").value,
		sort = field("sort").value;
	const now = Date.now(),
		start =
			key === "kev"
				? Math.floor(now / day) * day - (days - 1) * day
				: now - days * day;
	found = rows.filter((r) => {
		if (
			q &&
			!(/^cve-\d{4}-\d{4,}$/.test(q)
				? r.id.toLowerCase() === q
				: r.search.includes(q))
		)
			return false;
		if (key === "kev" && !r.k) return false;
		if (days && (time(date(r)) < start || time(date(r)) > now)) return false;
		switch (flag) {
			case "kev":
				return !!r.k;
			case "ransom":
				return r.k?.[6] === "Known";
			case "critical":
				return (r.score ?? 0) >= 9;
			case "high":
				return (r.score ?? 0) >= 7;
			case "epss":
				return (r.epss ?? 0) >= 0.1;
			case "missing":
				return r.score == null;
			default:
				return true;
		}
	});
	const val = (r: Row) => (sort === "CVSS" ? r.score : r.epss);
	found.sort(
		(a, b) =>
			(sort === "date" ? 0 : (val(b) ?? -1) - (val(a) ?? -1)) ||
			(date(b) || "").localeCompare(date(a) || ""),
	);
	page = 0;
	render(expand);
}
function show(id = "", note = "", flag = "", days = 0, key = "pub") {
	field("q").value = id;
	field("filter").value = flag;
	field("date").value = key;
	field("sort").value = "date";
	field("days").value = String(days);
	el("guide").textContent = note;
	filter(true);
	if (id || flag || days) el("explore").scrollIntoView({ block: "start" });
}
export function open(
	id: string,
	transfer: Transfer,
	download: (name: string, body: string) => void,
) {
	send = transfer;
	if (ready) {
		if (id) {
			show(id);
			lookupArchive(id);
		}
		return;
	}
	const now = Date.now(),
		late = now - Date.parse(data.checked) > 9 * 3600000;
	el("state").textContent =
		(late
			? t("⚠ Kontrol gecikti", "⚠ Check overdue")
			: t("Son başarılı kontrol", "Last successful check")) +
		" · " +
		stamp(data.checked) +
		"\nNVD Δ " +
		stamp(data.dates.modified) +
		"　 KEV " +
		kev.date +
		"　 EPSS " +
		epss.date;
	el("state").classList.toggle("late", late);
	const today = Math.floor(now / day) * day;
	for (const [label, count, fn] of [
		[
			t("Yayın · 24 saat", "Published · 24h"),
			rows.filter(
				(r) => time(r.published) >= now - day && time(r.published) <= now,
			).length,
			() => show("", "", "", 1),
		],
		[
			"KEV · 7d",
			recent.filter((r) => time(r.k?.[4]) >= today - 6 * day).length,
			() => show("", "", "kev", 7, "kev"),
		],
		[
			"CVSS ≥ 9",
			rows.filter((r) => (r.score ?? 0) >= 9).length,
			() => show("", "", "critical"),
		],
		[
			"KEV · Ransomware",
			recent.filter((r) => r.k?.[6] === "Known").length,
			() => show("", "", "ransom"),
		],
	] as const) {
		const b = button(el("kpi"), label, fn),
			n = document.createElement("b");
		n.textContent = String(count);
		b.prepend(n);
	}
	for (const r of recent.slice(0, 3))
		button(el("new"), r.k![4] + "\n" + r.id + "\n" + r.products[0], () =>
			show(r.id),
		);
	const lessons = [
		[
			"01 · Log4Shell",
			"CVE-2021-44228",
			t(
				"Apache Log4j sürümünü bağımlılık listende ara. CVSS teknik şiddeti, KEV ise gerçek istismar kanıtını gösterir.",
				"Check the Apache Log4j version in dependencies. CVSS describes severity. KEV confirms observed exploitation.",
			),
		],
		[
			"02 · EPSS",
			rows
				.filter((r) => !r.k && r.epss != null)
				.sort((a, b) => b.epss! - a.epss!)[0]?.id,
			t(
				"EPSS önümüzdeki 30 günde istismar olasılığı tahminidir. Bu kayıt KEV’de yok. Önce dışa açık varlıklarını kontrol et.",
				"EPSS estimates 30-day exploitation probability. This record is outside KEV. Start with exposed assets.",
			),
		],
		[
			"03 · Ransomware",
			recent.find((r) => r.k?.[6] === "Known")?.id,
			t(
				"CISA fidye yazılımı kampanyalarında kullanım bildirmiş. Bu senin sisteminin etkilendiğini göstermez. Sürüm ve günlükleri doğrula.",
				"CISA reports ransomware campaign use. Confirm versions and logs before concluding your system was affected.",
			),
		],
		[
			"04 · CVSS —",
			rows.find((r) => r.score == null)?.id,
			t(
				"Puan eksikliği düşük risk anlamına gelmez. Üretici bültenindeki etkilenen sürümleri kontrol et.",
				"Missing severity does not imply low risk. Check vendor guidance for affected versions.",
			),
		],
	];
	for (const [label, key, note] of lessons)
		if (label && key) button(el("lessons"), label, () => show(key, note));
	for (const k of ["q", "filter", "days", "sort", "date"])
		field(k).oninput = () => {
			el("guide").textContent = "";
			filter();
		};
	el("reset").onclick = () => show();
	el("next").onclick = () => {
		page++;
		render();
		el("count").scrollIntoView();
	};
	el("prev").onclick = () => {
		page--;
		render();
		el("count").scrollIntoView();
	};
	el("json").onclick = () =>
		download(
			"vulnerability-intel.json",
			JSON.stringify({
				checked: data.checked,
				epss: epss.date,
				kev: kev.date,
				items: found.map(({ search, k, ...r }) => ({
					...r,
					kev: k ? { added: k[4], action: k[5], ransomware: k[6] } : null,
				})),
			}),
		);
	el("body").hidden = false;
	setupArchive(send, download);
	ready = true;
	show();
	if (id) lookupArchive(id);
}
