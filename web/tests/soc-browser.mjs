import { chromium } from "playwright";
import { lab } from "../src/lab/catalog.ts";
import { soc } from "../src/soc/catalog.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const browser = await chromium.launch({ channel: "chrome" });
const p = await browser.newPage({ viewport: { width: 375, height: 812 } });
p.setDefaultTimeout(5000);
const base = (process.env.SOC_SITE || "http://127.0.0.1:4321") + "/apps/";
await p.goto(base);
await p.click('[data-group="SOC"]');
assert.equal(
	await p.locator(".tile:visible").count(),
	6 + lab.filter((a) => a[1] === "SOC").length,
);
await p.fill("input[type=search]", "Windows");
assert.equal(await p.locator(".tile:visible").count(), 1);
for (const [id] of soc) {
	await p.goto(base + id + "/");
	await p.click("#demo");
	await p.click("#go");
	await p.waitForSelector("tbody tr");
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
		id,
	);
	await p.fill("#filter", "nomatch-zzzz");
	assert.equal(await p.locator("tbody tr").count(), 0);
	await p.click("#clear");
	assert.equal(await p.inputValue("#records"), "");
}
await p.goto(base + "syslog/");
await p.setInputFiles("#upload", {
	name: "changes.txt",
	mimeType: "text/plain",
	buffer: Buffer.from(
		"Dec 17 10:00:00 host app: old\nDec 17 10:01:00 host app: =1+1",
	),
});
await p.waitForFunction(
	() => document.querySelector("#records").value.length > 0,
);
await p.click("#go");
for (const fmt of ["csv", "json"]) {
	const wait = p.waitForEvent("download");
	await p.click("#" + fmt);
	const content = readFileSync(await (await wait).path(), "utf8");
	if (fmt === "csv") assert.ok(content.includes("'=1+1"));
	else assert.equal(JSON.parse(content).rows.length, 2);
}
await p.goto(base + "strings/");
await p.setInputFiles("#upload", {
	name: "sample.bin",
	mimeType: "application/octet-stream",
	buffer: Buffer.from("forensic-test"),
});
await p.click("#go");
await p.waitForSelector("tbody tr");
assert.match(await p.innerText("tbody"), /forensic-test/);
assert.match(await p.innerText("#evidence"), /SHA-256 [a-f0-9]{64}/);
await browser.close();
console.log("SOC browser OK");
