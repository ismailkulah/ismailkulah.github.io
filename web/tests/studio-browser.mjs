import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { chromium } from "playwright";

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
await p.click("#case-intel");
await p.waitForSelector("#ti-list button");
assert.match(await p.innerText("#ti-list"), /example.org/);
await p.click("[data-tab=case]");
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
await p.click("[data-tab=hunt]");
await p.waitForSelector("#h-list summary");
assert.equal(await p.locator("#h-nav button").count(), 17);
assert.match(await p.innerText("#h-list"), /60.0 s/);
for (let i = 0; i < 17; i++) {
	await p.locator("#h-nav button").nth(i).click();
	assert.ok(await p.locator("#h-list summary").count());
	assert.match(await p.textContent("#h-kql"), /HuntEvents/);
}
await p.locator("#h-chart path").first().press("Enter");
await p.waitForSelector("#h-list details[open] pre");
await p.locator("#h-nav button").nth(2).click();
await p.locator("#h-list summary").first().click();
await p.waitForSelector('#h-list a[href^="#rule-"]');
assert.match(await p.innerText("#h-list"), /Write-Output/);
for (const ext of ["json", "csv"]) {
	const file = p.waitForEvent("download");
	await p.click("#h-" + ext);
	assert.equal((await file).suggestedFilename(), "hunt-2." + ext);
}
await p.click("#h-clear");
await p.setInputFiles("#h-file", {
	name: "hunt.csv",
	mimeType: "text/csv",
	buffer: Buffer.from(
		"Timestamp,Computer,EventID,ScriptBlockText\n2026-01-01T00:00:00Z,TEST,4104,<b>text</b>",
	),
});
await p.waitForSelector("#h-list summary");
assert.match(await p.innerText("#h-list"), /<b>text/);
await p.click("#h-demo");
await p.waitForSelector("#h-list summary");
await p.click("[data-tab=forensic]");
for (let i = 0; i < 10; i++) {
	await p.locator("#f-guides button").nth(i).click();
	await p.locator("#f-try").press("Enter");
	await p.waitForSelector("#f-report");
	assert.equal(
		(await p.locator("#f-timeline summary").count()) > 0,
		true,
		await p.textContent("#f-files"),
	);
	if (i === 8)
		assert.match(await p.innerText("#f-timeline"), /Training_Marker/);
}
const initSql = (await import("sql.js")).default;
const SQL = await initSql();
const database = new SQL.Database();
database.run(
	"CREATE TABLE urls(id,url,title); CREATE TABLE visits(id,visit_time,url,transition); INSERT INTO urls VALUES(1,'https://example.org','Demo'); INSERT INTO visits VALUES(1,13348540800000000,1,1)",
);
await p.setInputFiles("#f-file", {
	name: "History",
	mimeType: "application/octet-stream",
	buffer: Buffer.from(database.export()),
});
database.close();
await p.waitForSelector("#f-report");
assert.match(
	await p.innerText("#f-timeline"),
	/example.org/,
	await p.textContent("#f-files"),
);
await p.click("#f-demo");
await p.waitForSelector("#f-timeline summary");
assert.equal(await p.locator("#f-timeline summary").count(), 7);
assert.match(
	await p.locator("#f-timeline summary").first().innerText(),
	/TargetCreated/,
);
await p.locator("#f-bars button:enabled").first().click();
assert.equal(await p.locator("#f-timeline summary").count(), 1);
await p.click("#f-reset");
await p.selectOption("#f-source", "3");
await p.click("#f-timeline summary");
await p.locator("#f-timeline button").last().click();
assert.match(await p.inputValue("#f-notes"), /evtx.csv/);
assert.equal(await p.locator("#f-timeline summary").count(), 1);
const traceDownload = p.waitForEvent("download");
await p.click("#f-json");
const traceReport = JSON.parse(
	(await (await (await traceDownload).createReadStream()).toArray()).join(""),
);
assert.equal(traceReport.rows.length, 1);
assert.equal(traceReport.files[3].hash.length, 64);
await p.setInputFiles("#f-file", [
	{
		name: "bad.usn",
		mimeType: "application/octet-stream",
		buffer: Buffer.from([1, 2, 3]),
	},
	{
		name: "a.csv",
		mimeType: "text/csv",
		buffer: Buffer.from(
			"TimeCreated,Image\n2026-01-01T10:12:11+03:00,test.exe",
		),
	},
]);
await p.waitForSelector("#f-timeline summary");
assert.match(await p.innerText("#f-timeline"), /07:12:11/);
assert.match(await p.innerText("#f-files"), /USN tail/);
await p.click("#f-intel");
assert.match(await p.textContent("#ti-list"), /[a-f0-9]{64}/);
await p.click("#ti-clear");
await p.fill(
	"#indicator",
	"10.0.0.1\nhttps://user:pass@example.org/path?token=secret",
);
await p.click("#ti-add");
assert.equal(await p.locator("#services a").count(), 0);
assert.doesNotMatch(await p.textContent("#ti-list"), /secret|pass/);
for (const [i, re] of [
	/login.example.org/,
	/203.0.113.8/,
	/a{64}/,
	/CVE-2021-44228/,
].entries()) {
	await p.locator("#ti-demos button").nth(i).click();
	assert.match(await p.textContent("#ti-list"), re);
}
await p.locator("#ti-demos button").nth(1).click();
await p.click("#ti-hunt");
await p.waitForSelector("#h-list summary");
assert.equal(await p.locator("#h-list summary").count(), 6);
await p.click("#h-intel");
assert.match(await p.innerText("#ti-list"), /203.0.113.8/);
await p.click("#ti-back");
assert.match(await p.innerText("#ti-list"), /10.0.0.1/);
await p.setViewportSize({ width: 375, height: 812 });
for (const section of [
	"studio",
	"matrix",
	"case",
	"intel",
	"vault",
	"engineering",
	"hunt",
	"forensic",
]) {
	await p.click("[data-tab=" + section + "]");
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
		section,
	);
}
await b.close();
console.log("Studio OK");
