import {openTool} from "./open-tool.mjs"
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { mkdirSync, readFileSync } from "node:fs";
mkdirSync("reports", { recursive: true });
const b = await chromium.launch({ channel: "chrome" });
try {
	const base = process.env.SOC_SITE || "http://127.0.0.1:4321";
	const p = await b.newPage({ viewport: { width: 1420, height: 980 } });
	const errors = [];
	p.on("pageerror", (e) => {
		console.log(e);
		errors.push(e);
	});
	p.setDefaultTimeout(16000);
	await p.goto(base + "/apps/workspace/#investigation");
	await p.waitForSelector("#ic-examples button");
	const stats = () => p.locator("#ic-stats b").allTextContents();
	await p.setInputFiles("#ic-files", {
		name: "a.eml",
		mimeType: "message/rfc822",
		buffer: Buffer.from(
			"From: Test <a@example.org>\r\nDate: Mon, 12 Jan 2026 09:00:00 +0000\r\nSubject: Invoice\r\n\r\nhttps://login.example.org/check?secret=1",
		),
	});
	await p.fill(
		"#ic-text",
		"Timestamp,Computer,User,QueryName\n2026-01-12T09:01:00Z,LAB-07,ada,login.example.org",
	);
	await p.click("#ic-add");
	await p.waitForSelector("#ic-events summary");
	assert.equal((await stats())[1], "2");
	assert.match(await p.innerText("#ic-map"), /login.example.org/);
	await p.fill("#ic-notes", "Evidence reviewed");
	await p.click("#ic-add");
	await p.waitForFunction(() =>
		document.querySelector("#ic-status").textContent.includes("0 / 2"),
	);
	for (const [i, n] of [
		[1, 45],
		[2, 10],
		[0, 90],
	]) {
		await p.locator("#ic-examples button").nth(i).click();
		assert.equal((await stats())[0], String(n));
	}
	await p.locator("#investigation").evaluate((e) => e.scrollIntoView());
	await p.screenshot({ path: "reports/investigation.png" });
	await p.locator("#ic-reasons button").first().click();
	assert.equal(await p.locator("#ic-events details").count(), 1);
	await p.click("#ic-reset");
	await p.locator("#ic-map button").first().click();
	assert.equal(await p.locator("#ic-events details").count(), 1);
	await p.click("#ic-reset");
	await p.locator("#ic-mitre button").nth(1).click();
	await p.waitForSelector("#lookup");
	assert.match(await p.inputValue("#lookup"), /^T/);
	await openTool(p,"investigation");
	await p.click("#ic-intel");
	await p.waitForSelector("#ti-list button");
	await p.click("#ti-soc");
	await p.waitForSelector("#ic-result");
	await openTool(p,"hunt");
	await p.waitForSelector("#h-list summary");
	await p.click("#h-soc");
	await p.waitForSelector("#ic-result");
	await openTool(p,"forensic");
	await p.click("#f-demo");
	await p.waitForSelector("#f-report");
	await p.click("#f-soc");
	await p.waitForSelector("#ic-result");
	await p.click("#ic-back");
	assert.equal(await p.inputValue("#ic-notes"), "Evidence reviewed");
	for (const ext of ["json", "csv"]) {
		const ready = p.waitForEvent("download");
		await p.click("#ic-" + ext);
		const text = readFileSync(await (await ready).path(), "utf8");
		assert.match(text, /login.example.org/);
		assert.doesNotMatch(text, /secret=1/);
		if (ext === "json") assert.equal(JSON.parse(text).rows.length, 2);
	}
	await p.evaluate(() => {
		window.print = () => {
			document.title = document.querySelector("#incident-print").textContent;
		};
	});
	await p.click("#ic-print");
	assert.match(await p.title(), /Evidence reviewed/);
	await p.setViewportSize({ width: 375, height: 812 });
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
	);
	await p.goto(base + "/apps/phishing/");
	await p.locator("#lessons button").nth(2).click();
	await p.waitForSelector("#toIntel-soc");
	const popup = p.context().waitForEvent("page");
	await p.click("#toIntel-soc");
	const ti = await popup;
	await ti.waitForSelector("#ic-events summary", { timeout: 20000 });
	assert.match(await ti.innerText("#ic-events"), /Phishing Analyzer/);
	assert.equal(errors.length, 0);
	console.log("Investigation OK");
} finally {
	await b.close();
}
