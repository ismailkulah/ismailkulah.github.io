import { lab, binary } from "../src/lab/catalog.ts";
import { examine } from "../src/lab/text.ts";
import { decode } from "../src/lab/binary.ts";
import { demo } from "../src/lab/demo.ts";
import assert from "node:assert/strict";
for (const [id] of lab) {
	if (id === "manifest") continue;
	const files = demo(id);
	const r = binary.includes(id)
		? await decode(id, await files[0].arrayBuffer())
		: examine(
				id,
				await Promise.all(
					files.map(async (f) => ({ name: f.name, text: await f.text() })),
				),
			);
	assert.ok(r.rows.length, id);
	assert.ok(
		r.rows.every((x) => x.length === r.columns.length),
		id,
	);
	if (id === "imports") assert.equal(r.rows[0][1], "DemoFunction");
	if (id === "certs") assert.equal(r.rows[0][2], "PKCS#7");
	if (id === "pcapng") assert.equal(r.rows[0][6], 443);
	if (id === "sysmon") assert.equal(r.rows[1][3], "demo.exe");
	if (id === "prefetch") assert.equal(r.rows.length, 2);
	if (id === "sigma") assert.equal(r.rows[0][1], "BASIC OK");
	if (id === "superline") assert.equal(r.rows.length, 3);
	if (binary.includes(id))
		await assert.rejects(decode(id, new ArrayBuffer(12)));
}
assert.equal(
	examine("sigma", [
		{
			name: "bad.yml",
			text: "title: test\nlogsource: {product: windows}\ndetection: {sel: {x: y}, condition: missing}",
		},
	]).rows[0][1],
	"REVIEW",
);
