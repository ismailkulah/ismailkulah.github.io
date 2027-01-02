import {openTool} from "./open-tool.mjs"
import { chromium } from "playwright";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync } from "node:fs";
import { rootCertificates } from "node:tls";
import { X509Certificate } from "node:crypto";
import { fixture } from "../src/soc/fixtures.ts";
import { demo } from "../src/lab/demo.ts";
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
			"/apps/workspace/#networklab",
	);
	const save = async () => {
		await p.waitForSelector("#nf-body");
		const ready = p.waitForEvent("download");
		await p.click("#nf-json");
		return JSON.parse(readFileSync(await (await ready).path(), "utf8"));
	};
	for (let i = 0; i < 4; i++) {
		await p.locator("#nf-demos button").nth(i).click();
		const { rows, training } = await save();
		assert.ok(training);
		console.log(i, rows.length, rows[0].tags);
		if (i === 0) {
			assert.equal(rows[0].name, "portal.example.org");
			assert.equal(rows[0].ja3, "dbbd3a0ff9006f2cb985187d4dcd039b");
			assert.equal(rows[0].ja4, "t13d0205h2_62ed6f6ca7ad_9a0586ea5dd0");
			assert.ok(rows[1].tags.includes("TLS date"));
			await p.locator("#networklab").evaluate((e) => e.scrollIntoView());
			await p.screenshot({
				path: "reports/network.png",
				animations: "disabled",
			});
		}
		if (i === 1) {
			assert.equal(rows.length, 6);
			assert.ok(rows.every((x) => x.tags[0]?.includes("60.0s")));
		}
		if (i === 2) assert.deepEqual(rows[0].tags, ["DNS ≥40", "NXDOMAIN"]);
		if (i === 3) {
			assert.equal(rows[0].tags[0], "Upload ≥10 MiB");
			assert.equal(rows[1].tags[0], "IDS");
		}
	}
	await p.locator("#nf-filters button").last().click();
	assert.equal((await save()).rows.length, 1);
	await p.click("#nf-soc");
	await p.waitForSelector("#ic-events summary");
	assert.match(await p.innerText("#ic-events"), /Network/);
	await openTool(p,"networklab");
	await p.click("#nf-intel");
	await p.waitForSelector("#ti-list button");
	assert.match(await p.innerText("#ti-list"), /203.0.113.8/);
	await openTool(p,"networklab");
	await p.click("#nf-clear");
	const cert = new X509Certificate(rootCertificates[0]),
		raw = cert.raw;
	const len = (n) => [n >> 16, n >> 8, n & 255];
	const tls = Buffer.from([
		22,
		3,
		3,
		(raw.length + 10) >> 8,
		(raw.length + 10) & 255,
		11,
		...len(raw.length + 6),
		...len(raw.length + 3),
		...len(raw.length),
		...raw,
	]);
	const packet = Buffer.concat([Buffer.from(fixture("pcap")), tls]);
	packet.writeUInt32LE(packet.length - 40, 32);
	packet.writeUInt32LE(packet.length - 40, 36);
	packet.writeUInt16BE(packet.length - 54, 56);
	packet[87] = 24;
	const file = (name, buffer) => ({
		name,
		buffer,
		mimeType: "application/octet-stream",
	});
	await p.setInputFiles("#nf-files", [
		file("cert.pcap", packet),
		file("test.pcapng", Buffer.from(await demo("pcapng")[0].arrayBuffer())),
	]);
	await p.fill(
		"#nf-text",
		"#fields\tts\tid.orig_h\tid.resp_h\tquery\n1704067200\t10.0.0.1\t203.0.113.1\tportal.example.org\ninvalid",
	);
	await p.click("#nf-run");
	const report = await save();
	assert.equal(report.rows.length, 3);
	assert.equal(report.skipped, 1);
	assert.ok(
		report.rows.some(
			(r) =>
				r.fingerprint === cert.fingerprint256.replaceAll(":", "").toLowerCase(),
		),
	);
	await p.locator("#nf-map button").nth(1).click();
	assert.equal((await save()).rows.length, 2);
	await p.click("#nf-reset");
	await p.fill("#nf-q", "portal.example.org");
	assert.equal((await save()).rows.length, 1);
	const ready = p.waitForEvent("download");
	await p.click("#nf-csv");
	assert.match(
		readFileSync(await (await ready).path(), "utf8"),
		/portal.example.org/,
	);
	await p.evaluate(() => {
		window.print = () => {
			document.title = document.querySelector("#incident-print").textContent;
		};
	});
	await p.click("#nf-pdf");
	assert.match(await p.title(), /portal.example.org/);
	await p.setViewportSize({ width: 375, height: 812 });
	assert.ok(
		await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
	);
	assert.equal(errors.length, 0);
	console.log("Network OK");
} finally {
	await b.close();
}
