import assert from "node:assert/strict";
import { soc, samples } from "../src/soc/catalog.ts";
import { analyze, csv } from "../src/soc/analyze.ts";
for (const [id, category] of soc) {
	if (category === "DFIR") continue;
	const r = analyze(id, samples[id]);
	assert.ok(r.rows.length, id);
	assert.deepEqual(r.skipped, [], id);
	assert.ok(
		r.rows.every((row) => row.length === r.columns.length),
		id,
	);
}
assert.equal(
	analyze("auth", samples.auth.replace("09:03", "09:13")).rows.length,
	0,
);
assert.equal(analyze("match", samples.match).rows[0].at(-1), "3");
assert.deepEqual(
	analyze("traffic", samples.traffic + "\ninvalid").skipped,
	[2],
);
assert.equal(analyze("timeline", samples.timeline).rows[0][1], 2);
assert.equal(csv([["=1+1"]]), '"\'=1+1"');
import { inspect } from "../src/soc/forensic.ts";
import { fixture } from "../src/soc/fixtures.ts";
import { createHash } from "node:crypto";
for (const id of ["pcap", "mft", "pe", "strings"]) {
	const data = fixture(id);
	const digest = createHash("sha256")
		.update(new Uint8Array(data))
		.digest("hex");
	const r = await inspect(id, data);
	assert.equal(r.sha256, digest);
	if (id === "pcap") assert.equal(r.rows[0][6], 443);
	if (id === "mft") {
		assert.equal(r.rows.length, 2);
		assert.equal(r.rows[0][3], "demo.txt");
		assert.equal(r.rows[0][6], "2024-01-01T00:00:00.000Z");
	}
	if (id === "pe") assert.equal(r.rows[0][6], "R-X");
	if (id === "strings") assert.equal(r.rows[1][3], "DEMO-A");
	else await assert.rejects(inspect(id, data.slice(0, 12)));
}
const corrupt = fixture("mft");
new Uint8Array(corrupt)[510] = 0;
await assert.rejects(inspect("mft", corrupt));
