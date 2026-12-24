import { readFileSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
const kev = JSON.parse(readFileSync("src/workspace/kev.json", "utf8"));
const wanted = new Set(kev.items.map((x) => x[0]));
const text = gunzipSync(readFileSync("reports/intel/epss.csv.gz"), {
	maxOutputLength: 64000000,
}).toString();
const date = text.match(/score_date:(\d{4}-\d\d-\d\d)/)?.[1];
const entries = {};
for (const line of text.split("\n")) {
	const [id, score, percentile] = line.trim().split(",");
	if (!wanted.has(id)) continue;
	if (
		!score ||
		!percentile ||
		![score, percentile].every((n) => Number(n) >= 0 && Number(n) <= 1)
	)
		throw Error(id);
	entries[id] = [Number(score), Number(percentile)];
}
if (!date || Object.keys(entries).length < wanted.size * 0.7)
	throw Error("Incomplete EPSS");
writeFileSync("src/workspace/epss.json", JSON.stringify({ date, entries }));
console.log("FIRST EPSS", date, Object.keys(entries).length);
