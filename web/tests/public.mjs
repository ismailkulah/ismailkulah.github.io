import { lab } from "../src/lab/catalog.ts";
import { soc } from "../src/soc/catalog.ts";
import { readFileSync, readdirSync } from "node:fs";
import assert from "node:assert/strict";
const routes = [
	"",
	"about/",
	"hardware/",
	"projects/",
	"projects/time/",
	"blog/",
	...readdirSync("src/posts")
		.filter((name) => name.endsWith(".md"))
		.map((name) => "blog/" + name.slice(0, -3) + "/"),
	"blog/notes/",
	"apps/",
	"lab/",
	"contact/",
	"cv/",
	...[
		"time",
		"phishing",
		"detection",
		"workspace",
		...lab.map((x) => x[0]),
		...soc.map((x) => x[0]),
		"hash",
		"password",
		"json",
		"base64",
		"hex",
		"url",
		"defang",
		"digest",
		"privacy",
		"unicode",

		"redact",
		"signature",
	].map((id) => "apps/" + id + "/"),
];
import { existsSync } from "node:fs";
import { gunzipSync } from "node:zlib";
const atlas = [
	"intel-top",
	"intel-base",
	"ddr4",
	"nvme",
	"board",
	"gtx",
	"t8u",
	"sata",
	"dossier",
	"sinabis",
].flatMap((id) => ["", "-sm"].map((s) => "atlas/" + id + s + ".webp"));
for (const path of atlas) {
	const data = readFileSync("dist/" + path);
	assert.equal(data.toString("ascii", 8, 12), "WEBP");
	assert.ok(data.length < 1500000);
}
const allowed = new Set([
	...atlas,
	"404.html",
	"robots.txt",
	"rss.xml",
	"sitemap-index.xml",
	"sitemap-0.xml",
	"ui.js",
	"icon.svg",
	"card.png",
	...routes.flatMap((r) => [r + "index.html", "en/" + r + "index.html"]),
]);
if (existsSync("dist/vic-data/index.json")) {
	const meta = JSON.parse(readFileSync("dist/vic-data/index.json"));
	allowed.add("vic-data/index.json");
	let count = 0;
	function load(key) {
		const file = "vic-data/" + key + ".bin";
		allowed.add(file);
		return JSON.parse(
			gunzipSync(readFileSync("dist/" + file), { maxOutputLength: 64000000 }),
		);
	}
	for (const [y, [n]] of Object.entries(meta.sizes)) {
		assert.match(y, /^\d{4}$/);
		const index = load(y);
		assert.equal(index.length, n);
		const ids = new Set(),
			keys = new Set();
		for (const [num] of index) {
			assert.match(num, /^\d{4,}$/);
			ids.add("CVE-" + y + "-" + num);
			keys.add(y + "-" + Math.floor(Number(num) / 500));
		}
		assert.equal(ids.size, n);
		for (const key of keys)
			for (const row of load(key)) {
				assert.equal(
					key,
					y + "-" + Math.floor(Number(row.id.split("-")[2]) / 500),
				);
				assert.ok(ids.delete(row.id));
				count++;
			}
		assert.equal(ids.size, 0);
	}
	assert.equal(count, meta.total);
	console.log("Verified CVEs", count);
}
for (const entry of readdirSync("dist", {
	recursive: true,
	withFileTypes: true,
})) {
	if (entry.isDirectory()) continue;
	const path = entry.parentPath.slice(4).replace(/^\//, "");
	const file = path ? path + "/" + entry.name : entry.name;
	const wasm = file.match(
		/^_astro\/(sql-wasm-browser|yara_x_js_bg)-[\w-]+\.wasm$/,
	);
	if (wasm) {
		const path =
			wasm[1] === "sql-wasm-browser"
				? "sql.js/dist/sql-wasm-browser"
				: "@virustotal/yara-x/pkg/yara_x_js_bg";
		assert.ok(
			entry.isFile() &&
				readFileSync("dist/" + file).equals(
					readFileSync("node_modules/" + path + ".wasm"),
				),
		);
		continue;
	}
	assert.ok(
		entry.isFile() &&
			(allowed.has(file) || /^_astro\/[\w.-]+\.(css|js|woff2)$/.test(file)),
		file,
	);
}
