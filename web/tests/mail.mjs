import assert from "node:assert/strict";
import { mkdirSync, readFileSync } from "node:fs";
import { chromium } from "playwright";

mkdirSync("reports", { recursive: true });
const browser = await chromium.launch({ channel: "chrome" });
const p = await browser.newPage();
p.setDefaultTimeout(18000);
p.on("pageerror", console.error);
p.on("console", (m) => {
	if (m.type() === "error") console.error(m.text());
});
const requests = [];
p.on("request", (r) => {
	if (r.url().includes(".invalid")) requests.push(r.url());
});
await p.goto(
	(process.env.MAIL_TEST_SITE || "http://127.0.0.1:4321") + "/apps/phishing/",
);
await p.locator(".radar").scrollIntoViewIfNeeded();
await p.screenshot({ path: "reports/mail-pro.png" });
for (let i = 0; i < 8; i++) {
	await p.locator("#lessons button").nth(i).click();
	await p.waitForFunction(
		() =>
			document.querySelector("#progress").textContent.includes(" / ") ||
			document.querySelector("#progress").textContent.includes("tamamlanamadı"),
	);
	await p.waitForFunction(
		() =>
			!document.querySelector("#report").hidden ||
			document.querySelector("#progress").textContent.includes("tamamlanamadı"),
	);
	assert.ok(await p.isVisible("#report"), "Demo " + i);
	const save = p.waitForEvent("download");
	await p.click("#json");
	const r = JSON.parse(readFileSync(await (await save).path(), "utf8"));
	assert.equal(r.route.length, 2);
	if (i === 2) {
		const ready = p.context().waitForEvent("page");
		await p.click("#toIntel");
		const ti = await ready;
		await ti.waitForSelector("#ti-list button", { timeout: 18000 });
		assert.match(await ti.innerText("#ti-list"), /xn--/);
		assert.doesNotMatch(await ti.innerText("#ti-list"), /next=/);
		assert.ok(ti.url().endsWith("#intel"));
		await ti.close();
	}
	if (i === 0) assert.equal(r.score, 0);
	if (i === 1) assert.ok(r.score >= 35);
	if (i === 2)
		assert.ok(
			r.links.some((x) => x.type.startsWith("redirect")) &&
				r.indicators.some((x) => x.value.includes("xn--")),
		);
	if (i === 3) assert.equal(r.files[0].qr, "https://qr.invalid/verify");
	if (i === 4) assert.ok(r.files[0].pdf.includes("/OpenAction"));
	if (i === 5) assert.equal(r.files[0].entries.length, 2);
	if (i === 6) assert.deepEqual(r.files[0].yara, ["Lab_Marker"]);
	if (i === 7) assert.ok(r.score < 35);
}
const { burn } = await import("@kenjiuno/msgreader/lib/Burner.js");
const bytes = burn([
	{ name: "Root Entry", type: 5, length: 0, children: [1, 2] },
	...["0037", "1000"].map((key) => ({
		name: "__substg1.0_" + key + "001F",
		type: 2,
		length: 8,
		binaryProvider: () => Uint8Array.from(Buffer.from("Demo", "utf16le")),
	})),
]);
await p.setInputFiles("#eml", [
	{
		name: "message.msg",
		mimeType: "application/octet-stream",
		buffer: Buffer.from(bytes),
	},
	{
		name: "bad.eml",
		mimeType: "message/rfc822",
		buffer: Buffer.from("broken"),
	},
]);
await p.click("#inspect");
await p.waitForSelector("#queue button:nth-child(2)");
assert.match(
	await p.innerText("#queue"),
	/Demo/,
	await p.innerText("#progress"),
);
assert.match(await p.innerText("#queue"), /⚠/);
await p.click("#example");
await p.click("#inspect");
await p.waitForSelector("#report");
assert.match(await p.innerText("#verdict"), /Yüksek/);
await p.click("#wipe");
await p.fill("#source", "From: user@example.org\nSubject: test");
await p.click("#inspect");
await p.waitForSelector("#report");
assert.match(await p.innerText("#scope"), /Yalnızca/);
const raw = [
	"From: Test <a@example.org>",
	"Reply-To: b@example.net",
	"Subject: =?UTF-8?B?xLBzbWFpbA==?=",
	"Received: from relay.example.org by local.example.org; Tue, 15 Dec 2026 12:00:00 +0000",
	"Authentication-Results: mx.example.org;",
	" dmarc=fail; spf=pass",
	"MIME-Version: 1.0",
	"Content-Type: multipart/mixed; boundary=test",
	"",
	"--test",
	"Content-Type: text/html",
	"",
	'<img src="https://track.invalid/a"><a href="https://other.invalid/">https://example.org</a>',
	"--test",
	"Content-Type: application/octet-stream",
	"Content-Disposition: attachment; filename=test.exe",
	"Content-Transfer-Encoding: base64",
	"",
	"YWJj",
	"--test--",
	"",
].join("\r\n");
await p.setInputFiles("#eml", {
	name: "test.eml",
	mimeType: "message/rfc822",
	buffer: Buffer.from(raw),
});
await p.click("#inspect");
await p.waitForSelector("#report");
const dl = p.waitForEvent("download");
await p.click("#json");
const report = JSON.parse(readFileSync(await (await dl).path(), "utf8"));
assert.equal(
	report.files[0].sha256,
	"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
);
assert.equal(report.route[0].by, "local.example.org");
assert.equal(report.identity.subject, "İsmail");
assert.ok(report.auth[0].results.includes("dmarc=fail"));
assert.equal(report.links.length, 2);
assert.equal(report.mime.tree.length, 3);
await p.locator("#network g").first().press("Enter");
assert.ok(await p.innerText("#nodeInfo"));
const csv = p.waitForEvent("download");
await p.click("#csv");
assert.match(readFileSync(await (await csv).path(), "utf8"), /other.invalid/);
await p.evaluate(() => window.dispatchEvent(new Event("beforeprint")));
assert.match(await p.textContent("#paper"), /PHISHING ANALYZER PRO/);
await p.evaluate(() => window.dispatchEvent(new Event("afterprint")));
assert.deepEqual(requests, []);
await p.pdf({ path: "reports/mail.pdf" });
await p.setViewportSize({ width: 375, height: 800 });
await p.locator("details").evaluateAll((ds) =>
	ds.forEach((d) => {
		d.open = true;
	}),
);
assert.ok(
	await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
);
await p.click("#wipe");
assert.equal(await p.innerText("#sections"), "");
await p.fill("#source", "not a message");
await p.click("#inspect");
await p.waitForFunction(() =>
	document.querySelector("#progress").textContent.includes("tamamlanamadı"),
);
await browser.close();
console.log("Mail OK");
