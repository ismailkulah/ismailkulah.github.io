import { chromium } from "playwright";
import assert from "node:assert/strict";
const b = await chromium.launch({ channel: "chrome" });
try {
	const p = await b.newPage({ viewport: { width: 1360, height: 960 } });
	p.on("pageerror", console.error);
	p.setDefaultTimeout(45000);
	await p.goto(
		(process.env.SOC_SITE || "http://127.0.0.1:4321") + "/apps/workspace/#vic",
	);
	await p.waitForSelector("#vc-list summary");
	console.log(await p.innerText("#vc-state"), await p.innerText("#vc-count"));
	assert.equal(await p.locator("#vc-kpi button").count(), 4);
	assert.equal(await p.locator("#vc-lessons button").count(), 4);
	await p.locator("#vic").evaluate((e) => e.scrollIntoView());
	await p.screenshot({ path: "reports/vic.png" });
	for (const days of ["1", "7", "30"]) {
		await p.selectOption("#vc-days", days);
		if (await p.isDisabled("#vc-json")) {
			assert.equal(days, "1");
			continue;
		}
		const save = p.waitForEvent("download");
		await p.click("#vc-json");
		const rows = JSON.parse(
			(await (await (await save).createReadStream()).toArray()).join(""),
		).items;
		assert.ok(
			rows.length &&
				rows.every(
					(x) =>
						Date.now() - Date.parse(x.published + "Z") <
						Number(days) * 86400000 + 60000,
				),
		);
	}
	await p.locator("#vc-kpi button").nth(3).click();
	assert.match(await p.innerText("#vc-list"), /KEV/);
	for (const i of [1, 2, 3, 0]) {
		await p.locator("#vc-lessons button").nth(i).click();
		assert.equal(await p.locator("#vc-list details[open]").count(), 1);
		assert.ok((await p.innerText("#vc-guide")).length > 30);
	}
	assert.match(await p.innerText("#vc-list"), /CVE-2021-44228/);
	await p.click("#vc-list button");
	await p.waitForSelector("#ti-list button");
	assert.match(await p.innerText("#ti-list"), /CVE-2021-44228/);
	await p.locator("#ti-related button").first().click();
	await p.waitForSelector("#vc-list details[open]");
	await p.setViewportSize({ width: 375, height: 812 });
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
	);
	await p.click("#vc-reset");
	await p.click("#vc-next");
	await p.click("#vc-prev");
	console.log("VIC OK");
} finally {
	await b.close();
}
