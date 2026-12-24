import { createReadStream, readFileSync, writeFileSync } from "node:fs";
import { createGunzip, gunzipSync } from "node:zlib";
import { execFileSync } from "node:child_process";
import { pipeline } from "node:stream/promises";
const root = "reports/intel/",
	now = new Date(),
	year = now.getUTCFullYear(),
	day = 86400000;
const kev = JSON.parse(readFileSync("src/workspace/kev.json"));
const keys = new Set(kev.items.map((x) => x[0]));
const epss = new Map();
for (const line of gunzipSync(readFileSync(root + "epss.csv.gz"), {
	maxOutputLength: 64000000,
})
	.toString()
	.split("\n")) {
	const [id, p] = line.split(",");
	if (p && +p >= 0 && +p <= 1) epss.set(id, +p);
}
const data = new Map(),
	dates = {};
import { mkdirSync } from "node:fs";
import { gzipSync } from "node:zlib";
const archive = new Map();
function add(c) {
	if (
		!/^CVE-\d{4}-\d{4,}$/.test(c.id) ||
		!Number.isFinite(Date.parse(c.published))
	)
		throw Error("Invalid NVD record");

	if (archive.get(c.id)?.modified > c.lastModified) return;
	const metrics = c.metrics || {};
	const scores = [
		"cvssMetricV40",
		"cvssMetricV31",
		"cvssMetricV30",
		"cvssMetricV2",
	].flatMap((k) => metrics[k] || []);
	const metric = scores.find((x) => x.type === "Primary") || scores[0];
	const products = new Set(),
		versions = new Set();
	function visit(n) {
		for (const m of n.cpeMatch || []) {
			if (!m.vulnerable) continue;
			const [, , , v, p, version, update] = m.criteria.split(/(?<!\\):/);
			const span = [
				m.versionStartIncluding && ">= " + m.versionStartIncluding,
				m.versionStartExcluding && "> " + m.versionStartExcluding,
				m.versionEndIncluding && "<= " + m.versionEndIncluding,
				m.versionEndExcluding && "< " + m.versionEndExcluding,
			]
				.filter(Boolean)
				.join(" · ");
			versions.add(
				[
					v,
					p,
					span ||
						[version, update].filter((x) => x && x !== "*").join(" ") ||
						"*",
				].join(" / "),
			);
			if (v && p) products.add((v + " / " + p).replaceAll("_", " "));
		}
		for (const child of n.nodes || n.children || []) visit(child);
	}
	for (const n of c.configurations || []) visit(n);
	const row = {
		id: c.id,
		published: c.published,
		modified: c.lastModified,
		status: c.vulnStatus,
		score: metric?.cvssData.baseScore,
		vector: metric?.cvssData.vectorString,
		version: metric?.cvssData.version,
		source: metric?.source,
		products: [...products],
		summary: c.descriptions?.find((d) => d.lang === "en")?.value.slice(0, 380),
		epss: epss.get(c.id),
	};
	const cwe = [
		...new Set(
			(c.weaknesses || []).flatMap((w) => w.description.map((d) => d.value)),
		),
	];
	const links = (c.references || [])
		.filter(
			(r) =>
				r.tags?.some((tag) =>
					["Patch", "Vendor Advisory", "Release Notes"].includes(tag),
				) &&
				!r.tags.includes("Exploit") &&
				/^https:\/\//i.test(r.url),
		)
		.map((r) => r.url);
	archive.set(c.id, {
		...row,
		cwe,
		versions: [...versions],
		links: [...new Set(links)],
		summary: c.descriptions?.find((d) => d.lang === "en")?.value,
	});
	if (keys.has(c.id) || Date.parse(c.published + "Z") >= +now - 45 * day)
		data.set(c.id, row);
}
// NVD pretty-printed feeds can exceed V8's maximum string size. Parse one validated record at a time.
async function load(tag) {
	let buffer = "",
		count = 0,
		total;
	const zip = createGunzip();
	zip.setEncoding("utf8");
	await pipeline(
		createReadStream(root + tag + ".gz"),
		zip,
		async function (stream) {
			for await (const chunk of stream) {
				buffer += chunk;
				if (buffer.length > 16000000) throw Error("NVD feed layout changed");
				if (total === undefined) {
					const start = buffer.indexOf('"vulnerabilities" : [');
					if (start < 0) continue;
					const meta = JSON.parse(
						buffer.slice(0, start) + '"vulnerabilities":[]}',
					);
					total = meta.totalResults;
					dates[tag] = meta.timestamp;
					buffer = buffer.slice(buffer.indexOf("[", start) + 1);
				}
				let offset = 0;
				const sep = /\n  }, (?=\{\r?\n    "cve" :)/g;
				for (const match of buffer.matchAll(sep)) {
					add(JSON.parse(buffer.slice(offset, match.index + 4)).cve);
					count++;
					offset = match.index + 6;
				}
				buffer = buffer.slice(offset);
			}
		},
	);
	add(JSON.parse(buffer.slice(0, buffer.lastIndexOf("]"))).cve);
	if (++count !== total || total < 1) throw Error("Incomplete NVD " + tag);
	console.log(tag, count);
}
for (const tag of [
	...Array.from({ length: year - 2001 }, (_, i) => 2002 + i),
	"modified",
])
	await load(tag);
let n = 0;
for (;;) {
	const path = root + (n ? "nvdkev" + n : "nvdkev") + ".json";
	if (n) {
		await new Promise((r) => setTimeout(r, 6500));
		execFileSync("curl", [
			"-fsSL",
			"--retry",
			"3",
			"--max-time",
			"120",
			"https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&startIndex=" + n,
			"-o",
			path,
		]);
	}
	const page = JSON.parse(readFileSync(path));
	if (
		page.startIndex !== n ||
		!page.vulnerabilities.length ||
		page.totalResults < 1000
	)
		throw Error("Incomplete NVD KEV");
	for (const { cve } of page.vulnerabilities) add(cve);
	n += page.vulnerabilities.length;
	if (n >= page.totalResults) break;
}
for (const id of keys)
	if (!data.has(id)) data.set(id, { id, epss: epss.get(id), products: [] });
const items = [...data.values()].filter(
	(x) => x.status !== "Rejected" || keys.has(x.id),
);
if (
	items.length < keys.size + 500 ||
	!dates.modified ||
	+now - Date.parse(dates.modified + "Z") > 3 * day ||
	items.filter((x) => x.score != null).length < 500
)
	throw Error("Stale or incomplete NVD");
writeFileSync(
	"src/workspace/vic.txt",
	JSON.stringify({ checked: now, dates, items }),
);
console.log("VIC", items.length, dates);
const out = "public/vic-data/";
mkdirSync(out, { recursive: true });
const years = {},
	blocks = new Map(),
	sizes = {};
for (const r of archive.values()) {
	const [, y, num] = r.id.split("-");
	(years[y] ??= []).push([
		num,
		r.score,
		r.epss,
		r.cwe,
		r.products,
		r.status,
		r.published.slice(0, 10),
	]);
	const key = y + "-" + Math.floor(Number(num) / 500);
	if (!blocks.has(key)) blocks.set(key, []);
	blocks.get(key).push(r);
}
function save(key, rows) {
	const bytes = gzipSync(JSON.stringify(rows), { level: 5 });
	writeFileSync(out + key + ".bin", bytes);
	return bytes.length;
}
for (const [key, rows] of blocks) save(key, rows);
for (const [y, rows] of Object.entries(years))
	sizes[y] = [rows.length, save(y, rows)];
if (!years["1999"] || !archive.has("CVE-2014-0160") || archive.size < 250000)
	throw Error("Incomplete archive");
writeFileSync(
	out + "index.json",
	JSON.stringify({ checked: now, total: archive.size, sizes }),
);
console.log("Archive", archive.size, "IDs", blocks.size, "blocks");
