import { chromium } from "playwright";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync } from "node:fs";
mkdirSync("reports", { recursive: true });
const b = await chromium.launch({
	channel: "chrome",
	args: ["--enable-unsafe-swiftshader"],
});
try {
	const p = await b.newPage({ viewport: { width: 1380, height: 940 } });
	const errors = [];
	p.setDefaultTimeout(12000);
	p.on("pageerror", (e) => {
		errors.push(e);
		console.error(e);
	});
	const base = process.env.SOC_SITE || "http://127.0.0.1:4321";
	const go = async (path) => {
		await p.goto(base + path);
		await p.waitForLoadState("networkidle");
	};
	const shot = async (name) =>
		p.screenshot({ path: "reports/" + name + ".png" });
	await go("/");
	await shot("portal");
	await p.click(".hub:nth-child(3)");
	await p.waitForSelector('[data-group="Detection"][aria-pressed="true"]');
	assert.equal(await p.locator(".tile:visible").count(), 3);
	await go("/hardware/");
	await p.waitForSelector("#hw-parts button");
	await shot("hardware");
	for (const i of [1, 2, 0]) {
		await p.locator("#hw-models button").nth(i).click();
		await p.locator("#hw-parts button").nth(1).click();
		assert.match(await p.innerText("#hw-title"), /RAM|WRITE BLOCK/);
	}
	await p.click("#hw-spin");
	await p.click("#hw-home");
	await go("/apps/detection/");
	await p.fill("#find", "T1059.001");
	await p.click("#map-toggle");
	await p.waitForSelector("#map-body button");
	await shot("rules");
	await p.locator("#map-body button").first().click();
	await p.waitForSelector("#map-inspect");

	assert.ok((await p.locator("#splunk-rules a").count()) > 0);
	assert.ok((await p.locator("#atomic-tests div").count()) > 0);
	await p.locator("details:has(#inventory) summary").click();
	await p.fill("#inventory", "T1059.001");
	const wait = p.waitForEvent("download");
	await p.click("#map-export");
	const report = JSON.parse(readFileSync(await (await wait).path(), "utf8"));
	assert.ok(report.rows.some((r) => r.inventory && r.id === "T1059.001"));
	await p.setViewportSize({ width: 375, height: 812 });
	for (const path of [
		"/",
		"/hardware/",
		"/apps/",
		"/apps/detection/",
		"/apps/workspace/#forensic",
		"/blog/",
	]) {
		await go(path);
		assert.ok(
			await p.evaluate(
				() => document.documentElement.scrollWidth <= innerWidth,
			),
			path,
		);
	}
	await p.click('[data-group="Lab"]');
	assert.ok((await p.locator(".row:visible").count()) >= 9);
	await p.fill("input[type=search]", "HTB Brutus");
	await p.locator(".row:visible").first().click();
	const question = p.locator(".qa:visible").first();
	assert.ok(await question.locator("details p").isHidden());
	await question.locator("summary").click();
	assert.match(await question.innerText(), /root/);
	assert.deepEqual(errors, []);
	console.log("Centers OK");
} finally {
	await b.close();
}
