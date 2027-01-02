import { chromium } from "playwright";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
mkdirSync("reports", { recursive: true });
const b = await chromium.launch({ channel: "chrome" });
const p = await b.newPage({
	colorScheme: "light",
	viewport: { width: 1200, height: 800 },
});
const base = process.env.SOC_SITE || "http://127.0.0.1:4321";
p.on("response", (r) => {
	if (r.status() >= 400) console.error(r.status(), r.url());
});
p.on("pageerror", console.error);
p.on("console", (m) => {
	if (m.type() === "error") console.error(m.text());
});
await p.goto(base);
await p.screenshot({ path: "reports/home.png" });
await p.screenshot({
	path: "public/card.png",
	clip: { x: 0, y: 0, width: 1200, height: 630 },
});
await p.click("#theme");
assert.equal(await p.locator("html").getAttribute("data-theme"), "dark");
await p.click('a[href="/en/"]');
assert.equal(await p.locator("html").getAttribute("lang"), "en");
await p.setViewportSize({ width: 375, height: 812 });
await p.screenshot({ path: "reports/mobile.png" });
await p.click("#menu");
await p.click('nav a[href="/en/blog/"]');
await p.fill("input", "CTF");
assert.equal(await p.locator(".row:visible").count(), 1);
await p.goto(base + "/apps/time/");
await p.fill("input", "0");
assert.match(await p.innerText("output"), /1970/);
const queue = new Set(["/", "/en/", "/404.html"]);
for (const [id, value, expected] of [
	["json", '{"n":123}', '"n": 123'],
	["base64", "abc", "YWJj"],
	["password", "32", ""],
	[
		"hash",
		"",
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	],
]) {
	await p.goto(base + "/apps/" + id + "/");
	if (id === "hash")
		await p.setInputFiles("input[type=file]", {
			name: "abc.txt",
			mimeType: "text/plain",
			buffer: Buffer.from("abc"),
		});
	else await p.fill(".desk input,.desk textarea", value);
	await p.click("#run");
	await p.waitForSelector("#copy:enabled", { timeout: 3000 });
	const text = await p.textContent("output");
	if (id === "password") assert.equal(text.length, 32);
	else assert.ok(text.includes(expected), text);
	await p.click("#clear");
	assert.equal(await p.textContent("output"), "");
}
for (const path of queue) {
	const r = await p.goto(base + path);
	assert.ok(r.ok() || path === "/404.html", path);
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
		path,
	);
	for (const h of await p
		.locator("a")
		.evaluateAll((a) =>
			a.filter((x) => x.origin === location.origin).map((x) => x.pathname),
		))
		if (h.endsWith("/")) queue.add(h);
	await p.evaluate(
		(await import("node:fs")).readFileSync(
			"node_modules/axe-core/axe.min.js",
			"utf8",
		),
	);
	const v = await p.evaluate(async () =>
		window.axe ? (await window.axe.run()).violations.map((x) => x.id) : null,
	);
	assert.deepEqual(v, [], path);
}
console.log(queue.size);
await b.close();
