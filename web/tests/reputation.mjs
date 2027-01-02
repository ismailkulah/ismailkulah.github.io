import {openTool} from "./open-tool.mjs"
import assert from "node:assert/strict";
import { chromium } from "playwright";
const b = await chromium.launch({ channel: "chrome" });
try {
	for (const app of ["phishing", "workspace"]) {
		const p = await b.newPage({ viewport: { width: 375, height: 800 } });
		const requests = [];
		p.on("request", (r) => {
			if (r.url().includes("security.cloudflare-dns.com")) requests.push(r);
		});
		p.setDefaultTimeout(13000);
		await p.goto(
			(process.env.SOC_SITE || "http://127.0.0.1:4321") + "/apps/" + app + "/",
		);
		if (app === "phishing") await p.locator("#lessons button").first().click();
		else {
			await openTool(p,"intel");
			await p.fill(
				"#indicator",
				"https://malware.testcategory.com/path?secret=abc\n10.1.1.1\nprivate.invalid",
			);
			await p.click("#ti-add");
		}
		await p.waitForSelector("#rep-test");
		assert.ok(await p.isDisabled("#rep-run"));
		assert.equal(requests.length, 0);
		if (app === "workspace") {
			assert.equal(await p.locator("#rep-list input").count(), 1);
			await p.check("#rep-list input");
			assert.equal(requests.length, 0);
			await p.click("#rep-run");
		} else await p.click("#rep-test");
		await p.waitForSelector("#rep-out .blocked");
		assert.match(await p.innerText("#rep-out"), /90\/100/);
		assert.equal(requests.length, 1);
		assert.equal(
			requests[0].url(),
			"https://security.cloudflare-dns.com/dns-query?name=malware.testcategory.com&type=A",
		);
		assert.ok(!requests[0].headers().referer);
		assert.ok(
			await p.evaluate(
				() => document.documentElement.scrollWidth <= innerWidth,
			),
		);
		console.log(app, "OK");
		await p.close();
	}
} finally {
	await b.close();
}
