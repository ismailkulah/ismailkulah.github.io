import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { profiles, query, alarm, replay } from "../src/detection/engine.ts";
const data = JSON.parse(readFileSync("src/detection/index.json", "utf8"));
for (const m of data.matrices)
	for (const x of m.techniques) {
		assert.ok(
			x.summary &&
				x.analytics.length &&
				x.phases.some((k) => m.tactics.some((a) => a.key === k)),
			x.id,
		);
	}
for (const id of Object.keys(profiles)) {
	assert.ok(
		data.matrices[0].techniques.some((x) => x.id === id),
		id,
	);
	for (let p = 0; p < 6; p++) {
		for (const s of [
			query(id, p, false),
			query(id, p, true),
			alarm(id, p, 15, 2),
		])
			assert.ok(s.length > 70 && !s.includes("undefined"), id);
	}
}
const r = replay(
	"host,time\nws,1704067200\nWS,1704068099\nws,1704068100\nother,1704067200\nmissing,bad",
	15,
	2,
);
assert.deepEqual([r.events, r.invalid, r.alerts], [4, 1, 1]);
import { telemetry } from "../src/detection/engine.ts";
const ts = data.matrices.flatMap((m) => m.techniques);
console.log(
	"Telemetry",
	Array.from(
		{ length: 6 },
		(_, i) =>
			ts.filter((x) =>
				telemetry(
					x.analytics.flatMap((a) => a.logs),
					i,
				),
			).length,
	),
);
assert.equal(telemetry(["WinEventLog:Security · EventCode=4624"], 4), "");
