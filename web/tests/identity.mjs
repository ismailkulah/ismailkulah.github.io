import {openTool} from "./open-tool.mjs"
import { chromium } from "playwright";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync } from "node:fs";
mkdirSync("reports", { recursive: true });
const b = await chromium.launch({ channel: "chrome" });
try {
	const p = await b.newPage({ viewport: { width: 1400, height: 1010 } });
	p.setDefaultTimeout(14000);
	const errors = [];
	p.on("pageerror", (e) => {
		console.error(e);
		errors.push(e);
	});
	p.on("console", (m) => {
		if (m.type() === "error") console.error(m.text());
	});
	await p.goto(
		(process.env.SOC_SITE || "http://127.0.0.1:4321") +
			"/apps/workspace/#identity",
	);
	const report = async () => {
		await p.waitForSelector("#ad-out");
		const pending = p.waitForEvent("download");
		await p.click("#ad-json");
		return JSON.parse(readFileSync(await (await pending).path(), "utf8"))
			.events;
	};
	const demo = async (i) => {
		await p.locator("#ad-demo button").nth(i).click();
		return report();
	};
	const a = await demo(0);
	assert.deepEqual(a[1].links, [1]);
	assert.equal(a[2].rank, 1);
	await p.locator("#identity").evaluate((x) => x.scrollIntoView());
	await p.screenshot({ path: "reports/identity.png" });
	await p.check("#ad-high");
	assert.equal((await report()).length, 1);
	const s = await demo(1);
	assert.deepEqual(s[1].links, [1]);
	const raw = s.map((x) => x.r);
	raw[1].Computer = "DC-02";
	await p.fill("#ad-text", JSON.stringify(raw));
	await p.click("#ad-run");
	assert.deepEqual((await report())[1].links, []);
	for (const i of [2, 3]) {
		const x = await demo(i);
		assert.deepEqual(x[2].links, [1, 2]);
	}
	await demo(2);
	await p.click("#ad-intel");
	await p.waitForSelector("#ti-list button");
	await openTool(p,"identity");
	await p.click("#ad-soc");
	await p.waitForSelector("#ic-events summary");
	await openTool(p,"identity");
	await p.click("#ad-win");
	await p.waitForSelector("#w-out");
	await p.click("#w-ad");
	assert.equal((await report()).length, 4);
	await p.setViewportSize({ width: 375, height: 800 });
	await demo(0);
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
	);
	await p.setInputFiles("#ad-files", {
		name: "events.csv",
		mimeType: "text/csv",
		buffer: Buffer.from(
			"Channel,EventID,TargetUserName\nSecurity,4740,ada\nSystem,4740,ada",
		),
	});
	await p.click("#ad-run");
	assert.equal((await report()).length, 1);
	assert.deepEqual(errors, []);
	console.log("AD OK");
} finally {
	await b.close();
}
