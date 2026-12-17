import { chromium } from "playwright";
import assert from "node:assert/strict";
import { readFileSync, mkdirSync } from "node:fs";
mkdirSync("reports", { recursive: true });
const browser = await chromium.launch({ channel: "chrome" });
const p = await browser.newPage();
p.setDefaultTimeout(5000);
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
