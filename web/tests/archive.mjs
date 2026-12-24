import { chromium } from "playwright";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
mkdirSync("reports", { recursive: true });
const b = await chromium.launch({ channel: "chrome" });
try {
	const p = await b.newPage({ viewport: { width: 1440, height: 1050 } });
	p.setDefaultTimeout(60000);
	const files = [];
	p.on("pageerror", console.error);
	p.on("request", (r) => {
		if (r.url().includes("/vic-data/")) files.push(r.url());
	});
	await p.goto(
		(process.env.SOC_SITE || "http://127.0.0.1:4321") + "/apps/workspace/#vic",
	);
	await p.waitForSelector("#ar-meta:not(:empty)");
	console.log(await p.innerText("#ar-meta"));
	assert.equal(files.length, 1);
	await p.locator("#archive").evaluate((e) => e.scrollIntoView());
	await p.screenshot({ path: "reports/archive.png" });
	await p.locator("#ar-examples button").first().click();
	await p.waitForSelector("#ar-card article");
	assert.match(await p.innerText("#ar-card"), /CVE-2014-0160/);
	assert.equal(files.length, 2);
	await p.locator("#ar-card button").first().click();
	await p.locator("#ar-card button").nth(1).click();
	await p.locator("#ar-examples button").nth(1).click();
	await p.locator("#ar-card button").nth(1).click();
	assert.equal(await p.locator("#ar-compare article").count(), 2);
	for (const ext of ["csv", "json"]) {
		const ready = p.waitForEvent("download");
		await p.click("#ar-" + ext);
		const text = (
			await (await (await ready).createReadStream()).toArray()
		).join("");
		assert.match(text, /CVE-2014-0160/);
		assert.match(text, /CVE-2017-0144/);
	}
	await p.evaluate(() => {
		window.print = () => {
			document.title = document.querySelector("#vic-print").textContent;
		};
	});
	await p.click("#ar-print");
	assert.match(await p.title(), /CVE-2014-0160/);
	await p.click("#ar-clear");
	await p.selectOption("#ar-year", "2014");
	await p.fill("#ar-product", "openssl");
	await p.fill("#ar-cvss", "1");
	await p.click("#ar-run");
	await p.waitForSelector("#ar-list button");
	await p.click("#ar-clear");
	await p.fill("#ar-id", "CVE-1999-0095");
	await p.click("#ar-run");
	await p.waitForSelector("#ar-card article");
	assert.match(await p.innerText("#ar-card"), /CVE-1999-0095/);
	await p.setViewportSize({ width: 375, height: 812 });
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
	);
	await p.reload();
	await p.waitForSelector("#ar-watch button");
	assert.match(await p.innerText("#ar-watch"), /CVE-2014-0160/);
	console.log("Archive OK");
} finally {
	await b.close();
}
