import assert from "node:assert/strict";
import { soc, samples } from "../src/soc/catalog.ts";
import { analyze, csv } from "../src/soc/analyze.ts";
for (const [id] of soc) {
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
