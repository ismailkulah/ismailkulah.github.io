import assert from "node:assert/strict";
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
const b = await chromium.launch({ channel: "chrome" });
const p = await b.newPage({ viewport: { width: 1440, height: 940 } });
p.setDefaultTimeout(10000);
p.on("pageerror", console.error);
p.on("console", (m) => {
	if (m.type() === "error") console.error(m.text());
});
await p.goto(
	(process.env.SOC_SITE || "http://127.0.0.1:4321") + "/apps/workspace/",
);
await p.waitForSelector("#library option", { state: "attached" });
assert.ok((await p.locator("#library option").count()) > 2500);
mkdirSync("reports", { recursive: true });
await p.screenshot({ path: "reports/studio.png" });
await p.click("#sample");
await p.waitForSelector("#metrics span");
assert.match(await p.innerText("#metrics"), /FP 1/);
assert.match(await p.innerText("#summary"), /Precision 50.0%/);
assert.equal(await p.locator("#coverage progress").count(), 2);
assert.match(await p.textContent("#examples"), /FP · 3/);
const download = p.waitForEvent("download");
await p.click("#report");
const file = await download;
assert.equal(file.suggestedFilename(), "detection-review.json");
const report = JSON.parse(
	(await (await file.createReadStream()).toArray()).join(""),
);
assert.equal(report.stats.precision, 0.5);
assert.equal(report.stats.recall, 1);
await p.click("[data-tab=matrix]");
await p.click("#grid button.mapped");
await p.click("#rulelink");
assert.ok(await p.inputValue("#yaml"));
await p.click("[data-tab=case]");
await p.click("#case-demo");
await p.waitForSelector("#case-results details");
assert.match(await p.textContent("#case-results"), /example.org/);
await p.fill("#notes", "demo-note");
await p.click("#tovault");
const key = crypto.randomUUID();
await p.fill("#secret", key);
const dl = p.waitForEvent("download");
await p.click("#seal");
const path = await (await dl).path();
await p.click("[data-tab=case]");
await p.fill("#notes", "changed");
await p.click("#tovault");
await p.fill("#secret", key);
await p.setInputFiles("#sealed", path);
await p.click("#openvault");
await p.waitForSelector("#notes");
assert.equal(await p.inputValue("#notes"), "demo-note");
await p.click("[data-tab=engineering]");
for (const [i, match] of [
	/DeviceProcessEvents/,
	/4 → 2/,
	/2 \/ 2/,
	/2 \/ 3/,
	/LAB-01/,
	/removed/,
].entries()) {
	await p.click('[data-mode="' + i + '"]');
	await p.click("#edemo");
	await p.waitForSelector("#edown:enabled");
	assert.match(
		(await p.innerText("#estatus")) + " " + (await p.innerText("#eresults")),
		match,
	);
	if (i === 0) assert.equal(await p.locator("#eresults button").count(), 6);
	if (i === 4) assert.doesNotMatch(await p.innerText("#eresults"), /LAB-02/);
}
await p.setViewportSize({ width: 375, height: 812 });
for (const section of [
	"studio",
	"matrix",
	"case",
	"intel",
	"vault",
	"engineering",
]) {
	await p.click("[data-tab=" + section + "]");
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
		section,
	);
}
await b.close();
console.log("Studio OK");
