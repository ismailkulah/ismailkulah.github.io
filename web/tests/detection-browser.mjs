import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import assert from "node:assert/strict";
const b = await chromium.launch({ channel: "chrome" });
const p = await b.newPage({ viewport: { width: 1400, height: 940 } });
p.setDefaultTimeout(6000);
p.on("pageerror", console.error);
await p.goto(
	(process.env.SOC_SITE || "http://127.0.0.1:4321") + "/apps/detection/",
);
await p.waitForSelector("#vendors button");
mkdirSync("reports", { recursive: true });
await p.screenshot({ path: "reports/detection.png" });
for (const vendor of await p.locator("#vendors button").all()) {
	await vendor.click();
	for (let i = 0; i < 3; i++) {
		await p.selectOption("#kind", { index: i });
		assert.ok((await p.innerText("#code")).length > 70);
	}
}
await p.click("#demo");
assert.match(await p.innerText("#result"), /1 alarm/);
await p.fill("#threshold", "3");
assert.match(await p.innerText("#result"), /0 alarm/);
await p.setInputFiles("#matches", {
	name: "test.csv",
	mimeType: "text/csv",
	buffer: Buffer.from(
		"agent_hostname,_time\nws,1704067200\nws,1704067201\nws,1704067202",
	),
});
await p.waitForFunction(() =>
	document.querySelector("#result").textContent.includes("1 alarm"),
);
await p.fill("#find", "T1070.001");
assert.match(await p.innerText("#tid"), /T1685.005/);
for (const n of [1, 2, 0]) {
	await p.selectOption("#matrix", { index: n });
	assert.ok(await p.locator("#list button").count());
}
await p.selectOption("#scope", { index: 2 });
assert.equal(await p.locator("#list button").count(), 23);
await p.setViewportSize({ width: 375, height: 812 });
assert.ok(
	await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
);
console.log("Detection OK");
await b.close();
