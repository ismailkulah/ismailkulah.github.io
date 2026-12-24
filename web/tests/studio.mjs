import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { compile, simulate } from "../src/workspace/sigma.ts";
import { lock, unlock } from "../src/workspace/vault.ts";
const source = JSON.parse(readFileSync("src/workspace/rules.json"));
const index = JSON.parse(readFileSync("src/detection/index.json"));
assert.equal(source.length, index.rules.length);
let supported = 0;
for (const s of source) {
	try {
		compile(s);
		supported++;
	} catch {}
}
console.log("Sigma supported", supported, "/", source.length);
assert.ok(supported > 2000);
const rule =
	"title: Sample\nlogsource: {product: windows}\ndetection:\n  a_1:\n    Image|endswith: demo.exe\n    Message|contains|all: [hello, world]\n  b:\n    Account: service\n  condition: 1 of a_* and not b";
const r = simulate(
	rule,
	JSON.stringify([
		{ Image: "DEMO.exe", Message: "hello world", _label: "malicious" },
		{
			Image: "DEMO.exe",
			Message: "hello world",
			Account: "service",
			_label: "benign",
		},
		{ Image: "demo.exe", Message: "hello", _label: "malicious" },
	]),
);
assert.deepEqual([r.hits, r.tp, r.tn, r.fn], [[1], 1, 1, 1]);
assert.throws(() => compile(rule.replace("endswith", "re")));
const key = crypto.randomUUID();
const vault = await (await lock(key, "private-notes")).arrayBuffer();
assert.equal(await unlock(key, vault), "private-notes");
await assert.rejects(unlock(crypto.randomUUID(), vault));
new Uint8Array(vault)[34] ^= 1;
await assert.rejects(unlock(key, vault));
const reviewRule =
	"title: QA\nlogsource: {product: windows}\ndetection:\n  sel: {EventID: 4625}\n  unused: {User: guest}\n  condition: sel";
assert.deepEqual(compile(reviewRule).unused, ["unused"]);
const review = simulate(
	reviewRule,
	JSON.stringify([
		{ EventID: 4625, _label: "benign" },
		{ EventID: null, _label: "malicious" },
		{ EventID: 4625, _label: "malicious" },
		{},
	]),
);
assert.deepEqual(review.coverage, [{ field: "EventID", count: 2 }]);
assert.deepEqual(review.examples, { tp: [3], fp: [1], fn: [2] });
assert.equal(review.precision, 0.5);
assert.equal(review.recall, 0.5);
assert.equal(simulate(reviewRule, "{}").precision, null);
const { drafts, fixtures, replayLab } = await import(
	"../src/workspace/sigma.ts"
);
const first = compile(reviewRule),
	second = compile(reviewRule.replace("4625", "4624"));
assert.equal(drafts(first).length, 6);
for (const row of fixtures(first)) assert.equal(first.test(row), row._expected);
const chain = [6, 0, 1, 3].map((m) => ({
	_time: "2026-01-01T00:0" + m + ":00Z",
	EventID: m < 2 ? 4625 : 4624,
	Computer: m === 3 ? "B" : "A",
}));
const runChain = (minutes) =>
	replayLab(first, second, JSON.stringify(chain), "Computer", minutes, 2, "")
		.alerts;
assert.equal(runChain(5).length, 0);
assert.deepEqual(runChain(6), [{ entity: "A", ids: [2, 3], end: 1 }]);
const { sample, hunt, readEvents } = await import("../src/workspace/hunt.ts");
const fixture = readEvents(sample());
const leads = hunt(fixture, "203.0.113.8");
assert.deepEqual(
	leads.map((x) => x.length),
	[6, 2, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 30, 1, 6, 6],
);
assert.match(leads[2][0].reason, /Write-Output/);
assert.match(leads[4][0].reason, /60.0 s/);
assert.equal(
	hunt(
		fixture.map((x, i) => ({ ...x, Computer: String(i) })),
		"",
	)[8].length,
	0,
);
assert.equal(
	hunt(
		fixture.map((x, i) => ({ ...x, Computer: String(i) })),
		"",
	)[4].length,
	0,
);
assert.equal(hunt(fixture, "203.0.113.80")[15].length, 0);
assert.equal(
	hunt(
		fixture.filter((x) => !x.Phase),
		"",
	)[14].length,
	0,
);
assert.throws(() => readEvents('{"_time":"no timezone"}'));
assert.equal(
	readEvents("Timestamp,DeviceName\n2026-01-01T00:00:00+03:00,PC")[0].utc,
	"2025-12-31T21:00:00.000Z",
);
const { demoFiles, decode } = await import("../src/workspace/dfir.ts");
const artifacts = demoFiles();
for (const [i, f] of artifacts.entries()) {
	const buf = await f.arrayBuffer();
	const traces = decode(f.name, buf).rows;
	assert.equal(traces.length, i === 4 ? 2 : 1);
	assert.ok(traces.every((r) => r.subject.endsWith("demo.exe")));
	if (i < 3) assert.throws(() => decode(f.name, buf.slice(0, 32)));
	if (i === 1) assert.equal(traces[0].kind, "USN · Delete");
	if (i === 2) assert.equal(traces[0].utc, "2026-01-12T09:05:00.000Z");
}
