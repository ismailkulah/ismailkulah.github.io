import { chromium } from "playwright";
import { lab } from "../src/lab/catalog.ts";
import assert from "node:assert/strict";
import { readFileSync, mkdirSync } from "node:fs";
const b = await chromium.launch({ channel: "chrome" });
const p = await b.newPage({ viewport: { width: 375, height: 812 } });
p.setDefaultTimeout(5000);
p.on("pageerror", console.error);
p.on("console", (m) => {
	if (m.type() === "error") console.error(m.text());
});
const site = process.env.SOC_SITE || "http://127.0.0.1:4321";
for (const [id] of lab) {
	await p.goto(site + "/apps/" + id + "/");
	await p.click("#demo");
	await p.waitForFunction(
		() =>
			!document.querySelector("#result").hidden ||
			document.querySelector("#notice").textContent.includes("tamamlanamadı"),
	);
	assert.ok(await p.locator("tbody tr").count(), id);
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
		id,
	);
	assert.ok(await p.locator("#chart button").count(), id);
	await p.click("#chart button:first-child");
	await p.click("#clear");
	assert.equal(await p.locator("tbody tr").count(), 0);
}
await p.goto(site + "/apps/manifest/");
await p.setInputFiles("#files", [
	{
		name: "x.bin",
		buffer: Buffer.from("abc"),
		mimeType: "application/octet-stream",
	},
	{
		name: "x.sha256",
		buffer: Buffer.from("0".repeat(64) + "  x.bin"),
		mimeType: "text/plain",
	},
]);
await p.click("#go");
await p.waitForSelector("tbody tr");
assert.match(await p.innerText("tbody"), /MISMATCH/);
const wait = p.waitForEvent("download");
await p.click("#json");
assert.equal(
	JSON.parse(readFileSync(await (await wait).path(), "utf8")).evidence.length,
	2,
);
await p.goto(site + "/apps/superline/");
await p.setViewportSize({ width: 1300, height: 900 });
await p.click("#demo");
await p.waitForSelector("tbody tr");
mkdirSync("reports", { recursive: true });
await p.screenshot({ path: "reports/dfir.png", fullPage: true });
await b.close();
console.log("22 modules OK");
