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
