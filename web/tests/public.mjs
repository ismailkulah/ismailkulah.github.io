import { lab } from "../src/lab/catalog.ts";
import { soc } from "../src/soc/catalog.ts";
import { readdirSync } from "node:fs";
import assert from "node:assert/strict";
const routes = [
	"",
	"about/",
	"projects/",
	"projects/time/",
	"blog/",
	"blog/utc/",
	"blog/notes/",
	"apps/",
	"lab/",
	"contact/",
	"cv/",
	...[
		"time",
		"phishing",
		"detection","workspace",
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
		"frequency",
		"redact",
		"signature",
		"uuid",
	].map((id) => "apps/" + id + "/"),
];
const allowed = new Set([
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
for (const entry of readdirSync("dist", {
	recursive: true,
	withFileTypes: true,
})) {
	if (entry.isDirectory()) continue;
	const path = entry.parentPath.slice(4).replace(/^\//, "");
	const file = path ? path + "/" + entry.name : entry.name;
	assert.ok(
		entry.isFile() &&
			(allowed.has(file) || /^_astro\/[\w.-]+\.(css|js|woff2)$/.test(file)),
		file,
	);
}
