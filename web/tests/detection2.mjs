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
			"/apps/workspace/#detection2",
	);
	const save = async () => {
		await p.waitForSelector("#de-result");
		const ready = p.waitForEvent("download");
		await p.click("#de-export");
		return JSON.parse(readFileSync(await (await ready).path(), "utf8")).result;
	};
	const lesson = async (i) => {
		await p.locator("#de-lessons button").nth(i).click();
		await p.waitForSelector("#de-result");
	};
	await p.waitForSelector("#de-lessons button");
	await p.screenshot({
		path: "reports/detection2.png",
		animations: "disabled",
	});
	for (let i = 0; i < 4; i++) {
		await lesson(i);
		const r = await save();
		assert.deepEqual(
			[r.after.hits, r.after.tp, r.after.fp, r.after.fn, r.alerts.length],
			[3, 2, 1, 1, 1],
		);
		for (let j = 0; j < 6; j++) {
			await p.locator("#de-tabs button").nth(j).click();
			assert.equal(await p.locator("#de-queries pre").count(), 2);
		}
	}
	for (const User of ["svc-lab", "ada"]) {
		await p.fill("#de-ex", JSON.stringify({ User }));
		await p.click("#de-run");
		const r = await save();
		assert.deepEqual(
			[r.after.fp, r.after.fn],
			User === "ada" ? [1, 3] : [0, 1],
		);
	}
	await p.fill("#de-ex", "");
	await p.setInputFiles("#de-file", {
		name: "events.csv",
		mimeType: "text/csv",
		buffer: Buffer.from("Computer,EventID,LogonType\nLab,4625,3\nLab,4624,3"),
	});
	await p.waitForFunction(() =>
		document.querySelector("#de-data").value.startsWith("Computer"),
	);
	await p.click("#de-run");
	const csv = await save();
	assert.equal(csv.after.unlabelled, 2);
	assert.equal(csv.after.hits, 1);
	await p.click("#de-generate");
	await p.waitForFunction(() =>
		document.querySelector("#de-data").value.includes("_expected"),
	);
	await lesson(2);
	await p.click("#de-soc");
	await p.waitForSelector("#ic-events summary");
	await openTool(p,"detection2");
	await p.click("#de-intel");
	await p.waitForSelector("#ti-list button");
	await openTool(p,"detection2");
	await p.click("#de-clear");
	await openTool(p,"networklab");
	await p.locator("#nf-demos button").nth(1).click();
	await p.waitForSelector("#nf-body");
	await p.click("#nf-d2");
	await p.waitForSelector("#de-result");
	await p.setViewportSize({ width: 375, height: 820 });
	await lesson(0);
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
	);
	assert.deepEqual(errors, []);
	console.log("Detection 2.0 OK");
} finally {
	await b.close();
}
