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
	const ready = () =>
		p.locator("#at-photo").evaluate(async (img) => {
			await img.decode();
			return img.naturalWidth;
		});
	assert.ok((await ready()) > 1200);
	await shot("hardware");
	await p.locator("#at-marks button").nth(1).hover();
	assert.match(await p.innerText("#at-title"), /Model/);
	await p.click("#at-flip");
	assert.ok((await ready()) > 1200);
	assert.match(await p.getAttribute("#at-photo", "src"), /intel-base/);
	await p.click("#at-plus");
	assert.equal(await p.innerText("#at-reset"), "150%");
	await p.click("#at-reset");
	await p.click("#at-points");
	assert.ok(await p.isHidden("#at-marks"));
	await p.click("#at-points");
	await p.click("#at-full");
	await p.waitForSelector("#at-full[aria-pressed=true]");
	await p.click("#at-full");
	await p.waitForSelector("#at-full[aria-pressed=false]");
	await p.click("#at-dfir");
	assert.match(await p.innerText("#at-model"), /Tableau T8u/);
	await ready();
	await shot("tableau");
	assert.equal(await p.locator("[data-device]").count(), 9);
	for (const b of await p.locator("[data-device]").all()) {
		await b.click();
		assert.ok((await ready()) > 1100);
		assert.ok(
			(await p.getAttribute("#at-credit", "href")).startsWith(
				"https://commons.wikimedia.org/",
			),
		);
		assert.ok((await p.locator("#at-marks button").count()) >= 3);
		await p.locator("#at-choices button").last().click();
		assert.ok((await p.innerText("#at-note")).length > 30);
	}
	await p.click("#diagrams summary");
	await p.waitForSelector("#hw-parts button");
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
	await go("/en/hardware/#tableau-t8u");
	await ready();
	await shot("atlas-mobile");
	assert.match(await p.innerText("#at-title"), /Write protection/);
	for (const b of await p.locator("[data-device]").all()) {
		await b.click();
		await ready();
		assert.ok(
			await p.evaluate(
				() => document.documentElement.scrollWidth <= innerWidth,
			),
		);
	}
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
