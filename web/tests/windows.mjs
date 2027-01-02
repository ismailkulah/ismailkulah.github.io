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
			"/apps/workspace/#winlog",
	);
	p.setDefaultTimeout(50000);
	const wait = async () => {
		await p.waitForFunction(
			() =>
				!document.querySelector("#w-out").hidden ||
				/error|hata|süre/i.test(document.querySelector("#w-state").textContent),
		);
		console.log(
			await p.innerText("#w-state"),
			await p.innerText("#w-count"),
			await p.innerText("#w-notice"),
		);
		assert.ok(await p.isVisible("#w-out"));
	};
	const save = async (id = "json") => {
		const done = p.waitForEvent("download");
		await p.click(`#w-${id}`);
		const s = readFileSync(await (await done).path(), "utf8");
		return id === "json" ? JSON.parse(s) : s;
	};
	const demo = async (i) => {
		await p.locator("#w-cases button").nth(i).click();
		await wait();
		return (await save()).events;
	};
	const back = () => openTool(p,"winlog");
	if (process.env.WIN_SAMPLE) {
		await p.setInputFiles("#w-file", process.env.WIN_SAMPLE);
		await p.click("#w-run");
		await wait();
		assert.ok(parseInt(await p.innerText("#w-count"), 10) > 100);
	}
	const a = await demo(0);
	assert.equal(a[3].related.length, 3);
	assert.ok(a[3].points >= 65);
	await p.locator("#winlog").evaluate((x) => x.scrollIntoView());
	await p.screenshot({ path: "reports/windows.png", animations: "disabled" });
	await p.click("#w-soc");
	await p.waitForSelector("#ic-events summary");
	await back();
	await p.click("#w-intel");
	await p.waitForSelector("#ti-list button");
	await back();
	await p.click("#w-d2");
	await p.waitForSelector("#de-result");
	await back();
	const c = await demo(1);
	assert.equal(c[1].parent, 1);
	assert.equal(c[2].r.ScriptBlockTextFull, "Get-Date");
	await demo(2);
	const d = await demo(3);
	assert.ok(d.some((x) => x.ids.includes("T1070.001")));
	console.log(
		"Sigma",
		d.flatMap((x) => x.sigma),
	);
	assert.ok(d.some((x) => x.sigma.length > 0));
	await p.evaluate(() => {
		window.print = () => {
			document.body.dataset.printed = String(
				document.querySelector("#w-paper").textContent.includes("1102"),
			);
		};
	});
	await p.click("#w-print");
	assert.equal(await p.getAttribute("body", "data-printed"), "true");
	await p.locator("#w-out").evaluate((x) => x.scrollIntoView());
	await p.screenshot({ path: "reports/windows-out.png" });
	await p.fill("#w-find", "7045");
	assert.equal((await save()).events.length, 1);
	await p.fill("#w-notes", "<script>alert(1)</script>");
	assert.ok((await save("html")).includes("&lt;script&gt;"));
	await p.setInputFiles("#w-file", [
		{
			name: "a.xml",
			mimeType: "text/xml",
			buffer: Buffer.from(
				'<Events><Event><System><EventID>4625</EventID><Channel>Security</Channel><Computer>LAB</Computer><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System><EventData><Data Name="TargetUserName">ada</Data></EventData></Event></Events>',
			),
		},
		{
			name: "b.csv",
			mimeType: "text/csv",
			buffer: Buffer.from("EventID,Channel\n7045,System"),
		},
	]);
	await p.click("#w-run");
	await wait();
	const r = await save();
	assert.equal(r.events.length, 2);
	assert.equal(r.events[0].r.User, "ada");
	await p.fill(
		"#w-text",
		JSON.stringify(
			a.map((x, i) => ({
				...x.r,
				IpAddress: i === 3 ? "192.0.2.1" : x.r.IpAddress,
				SourceIp: "",
			})),
		),
	);
	await p.click("#w-run");
	await wait();
	assert.equal((await save()).events[3].related.length, 0);
	await p.setViewportSize({ width: 375, height: 810 });
	await demo(1);
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
	);
	assert.deepEqual(errors, []);
	console.log("Windows OK");
} finally {
	await b.close();
}
