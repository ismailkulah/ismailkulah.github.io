import assert from "node:assert/strict";
import { convert } from "../src/data.ts";
assert.equal(convert("0"), "1970-01-01T00:00:00.000Z");
assert.equal(convert("-1"), "1969-12-31T23:59:59.000Z");
for (const bad of ["", "1.5", "abc", "1704067200000"])
	assert.equal(convert(bad), null);
import { password, transform } from "../src/tools.ts";
assert.throws(() => password(15));
assert.match(password(128), /^[A-Za-z0-9_-]{128}$/);
assert.equal(transform(transform("İş 🔐", false, false), false, true), "İş 🔐");
assert.equal(
	transform('{"x": 9007199254740993,"y":"a b"}', true, true),
	'{"x":9007199254740993,"y":"a b"}',
);
assert.throws(() => transform("{", true, false));
import { processInput, signature } from "../src/extra.ts";
for (const [id, input, expected] of [
	["hex", "İ", "c4b0"],
	["url", "a b", "a%20b"],
	["defang", "https://example.org", "hxxps://example[.]org"],
	["frequency", "a\nb\na", "2 × a"],
	["unicode", "\u200B", "U+200B"],
	["redact", "a@example.org 127.0.0.1", "[EMAIL] [IP]"],
	["digest", "abc", "ba7816bf"],
	[
		"privacy",
		"https://example.org/?utm_source=x&a=b",
		"https://example.org/?a=b",
	],
])
	assert.ok(
		(await processInput(id, input, false, true)).includes(expected),
		id,
	);
assert.equal(
	new Set((await processInput("uuid", "", false, true)).split("\n")).size,
	10,
);
assert.match(await signature(new File(["%PDF-"], "a"), true), /^PDF/);
