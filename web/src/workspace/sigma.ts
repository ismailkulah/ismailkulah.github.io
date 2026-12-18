import { parse } from "yaml";
type Obj = Record<string, unknown>;
type Atom = { field: string; op: string; val: string };
type Node = {
	plan: (yes: boolean, seed: number) => Atom[];
	atoms: Atom[];
	render: (
		fn: (a: Atom) => string,
		neg?: (s: string) => string,
		upper?: boolean,
	) => string;
	test: (o: Obj) => boolean;
	kql: string;
	spl: string;
	fields: string[];
};
function bad(reason: string): never {
	throw Error(reason);
}
const combine = (nodes: Node[], and: boolean): Node => {
	if (!nodes.length) bad("Empty selection");
	return {
		plan: (yes, seed) =>
			yes === and
				? nodes.flatMap((n) => n.plan(yes, seed))
				: nodes[seed % nodes.length].plan(yes, seed),
		atoms: nodes.flatMap((n) => n.atoms),
		render: (fn, neg, upper) =>
			"(" +
			nodes
				.map((n) => n.render(fn, neg, upper))
				.join(upper ? (and ? " AND " : " OR ") : and ? " and " : " or ") +
			")",
		fields: nodes.flatMap((n) => n.fields),
		test: (o) =>
			and ? nodes.every((n) => n.test(o)) : nodes.some((n) => n.test(o)),
		kql: "(" + nodes.map((n) => n.kql).join(and ? " and " : " or ") + ")",
		spl: "(" + nodes.map((n) => n.spl).join(and ? " AND " : " OR ") + ")",
	};
};
function selection(x: unknown): Node {
	if (Array.isArray(x)) return combine(x.map(selection), false);
	if (!x || typeof x !== "object") bad("Unsupported keyword selection");
	return combine(
		Object.entries(x).map(([key, value]) => {
			const [field, ...mods] = key.split("|");
			if (!/^[a-zA-Z_]\w*$/.test(field)) bad(key);
			const all = mods.includes("all"),
				ops = mods.filter((x) => x !== "all");
			if (
				ops.length > 1 ||
				ops.some((x) => !["contains", "startswith", "endswith"].includes(x))
			)
				bad(key);
			const op = ops[0] || "equals";
			return combine(
				(Array.isArray(value) ? value : [value]).map((v) => {
					if (
						!["string", "number", "boolean"].includes(typeof v) ||
						/[*?\r\n]/.test(String(v))
					)
						bad("Unsupported literal / wildcard · " + key);
					const val = String(v).toLowerCase();
					if (!val) bad("Empty literal");
					const quoted = JSON.stringify(val);
					const a = "lower(tostring('" + field + "'))";
					const expr =
						op === "equals"
							? a + "=" + quoted
							: op === "contains"
								? "match(" +
									a +
									", " +
									JSON.stringify(val.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")) +
									")"
								: op === "startswith"
									? "substr(" + a + ",1," + val.length + ")=" + quoted
									: "substr(" + a + ",-" + val.length + ")=" + quoted;
					return {
						plan: (yes: boolean) => (yes ? [{ field, op, val }] : []),
						atoms: [{ field, op, val }],
						render: (fn: (a: Atom) => string) => fn({ field, op, val }),
						fields: [field],
						test: (o: Obj) => {
							if (!Object.hasOwn(o, field) || o[field] == null) return false;
							const s = String(o[field]).toLowerCase();
							return op === "equals"
								? s === val
								: op === "contains"
									? s.includes(val)
									: op === "startswith"
										? s.startsWith(val)
										: s.endsWith(val);
						},
						kql:
							"tostring(['" +
							field +
							"']) " +
							(op === "equals" ? "=~" : op) +
							" " +
							quoted,
						spl: "coalesce((" + expr + "),false())",
					};
				}),
				all,
			);
		}),
		true,
	);
}
export function compile(text: string) {
	if (text.length > 100000) bad("100 KB");
	const rule = parse(text, { maxAliasCount: 0 });
	if (!rule?.title || !rule.logsource || !rule.detection)
		bad("title / logsource / detection");
	const { condition, ...selectors } = rule.detection;
	if (typeof condition !== "string" || condition.length > 4096)
		bad("condition");
	const parts = condition
		.replace(/([()])/g, " $1 ")
		.trim()
		.split(/\s+/);
	const used = new Set<string>();
	function use(k: string) {
		used.add(k);
		return selection(selectors[k]);
	}
	let i = 0;
	function atom(): Node {
		const name = parts[i++];
		if (name === "(") {
			const n = or();
			if (parts[i++] !== ")") bad(")");
			return n;
		}
		if (name === "not") {
			const n = atom();
			return {
				plan: (yes, seed) => n.plan(!yes, seed),
				atoms: n.atoms,
				render: (fn, neg, upper) =>
					(neg || ((s: string) => "not (" + s + ")"))(n.render(fn, neg, upper)),
				fields: n.fields,
				test: (o) => !n.test(o),
				kql: "not(" + n.kql + ")",
				spl: "NOT (" + n.spl + ")",
			};
		}
		if ((name === "1" || name === "all") && parts[i] === "of") {
			i++;
			const glob = parts[i++];
			if (!glob || !(glob === "them" || /^\w+\*$/.test(glob))) bad("of");
			return combine(
				Object.keys(selectors)
					.filter((k) => glob === "them" || k.startsWith(glob.slice(0, -1)))
					.map(use),
				name === "all",
			);
		}
		if (!Object.hasOwn(selectors, name)) bad("condition · " + name);
		return use(name);
	}
	function and() {
		const nodes = [atom()];
		while (parts[i] === "and") {
			i++;
			nodes.push(atom());
		}
		return combine(nodes, true);
	}
	function or() {
		const nodes = [and()];
		while (parts[i] === "or") {
			i++;
			nodes.push(and());
		}
		return combine(nodes, false);
	}
	const tree = or();
	if (i !== parts.length) bad("condition · " + parts[i]);
	return {
		text,
		unused: Object.keys(selectors).filter((k) => !used.has(k)),
		...tree,
		fields: [...new Set(tree.fields)],
		rule,
	};
}
export function simulate(text: string, events: string) {
	const tree = compile(text);
	if (events.length > 5000000) bad("5 MB");
	const records = events.trim().startsWith("[")
		? JSON.parse(events)
		: events
				.split(/\r?\n/)
				.filter((x) => x.trim())
				.map((x) => JSON.parse(x));
	if (!Array.isArray(records) || records.length > 50000 || !records.length)
		bad("1–50 000");
	const hits: number[] = [];
	let tp = 0,
		fp = 0,
		tn = 0,
		fn = 0;
	const populated = new Map<string, number>();
	const examples = {
		tp: [] as number[],
		fp: [] as number[],
		fn: [] as number[],
	};
	records.forEach((o, i) => {
		if (!o || typeof o !== "object" || Array.isArray(o))
			bad("Record " + (i + 1));
		for (const f of tree.fields)
			if (Object.hasOwn(o, f)) {
				if (o[f] !== null && typeof o[f] === "object") bad("Nested field " + f);
				if (o[f] != null && String(o[f]).trim())
					populated.set(f, (populated.get(f) || 0) + 1);
			}
		const yes = tree.test(o);
		if (yes) hits.push(i + 1);
		if (o._label === "malicious") {
			if (yes) {
				tp++;
				examples.tp.push(i + 1);
			} else {
				fn++;
				examples.fn.push(i + 1);
			}
		}
		if (o._label === "benign") {
			if (yes) {
				fp++;
				examples.fp.push(i + 1);
			} else tn++;
		}
	});
	return {
		total: records.length,
		examples,
		coverage: tree.fields.map((field) => ({
			field,
			count: populated.get(field) || 0,
		})),
		precision: tp + fp ? tp / (tp + fp) : null,
		recall: tp + fn ? tp / (tp + fn) : null,
		hits,
		tp,
		fp,
		fn,
		tn,
		unlabelled: records.length - tp - fp - fn - tn,
		missing: tree.fields.filter((f) => !populated.has(f)),
	};
}

type Tree = ReturnType<typeof compile>;
export function drafts(tree: Tree) {
	const process =
		tree.rule.logsource.category === "process_creation" &&
		tree.rule.logsource.product === "windows";
	const map: Record<string, string[]> = {
		Image: [
			"NewProcessName",
			"ImageFileName",
			"FolderPath",
			"action_process_image_path",
		],
		CommandLine: [
			"CommandLine",
			"CommandLine",
			"ProcessCommandLine",
			"action_process_image_command_line",
		],
		ParentImage: [
			"ParentProcessName",
			"ParentBaseFileName",
			"InitiatingProcessFolderPath",
			"actor_process_image_path",
		],
		Computer: ["Computer", "ComputerName", "DeviceName", "agent_hostname"],
		User: [
			"SubjectUserName",
			"UserName",
			"AccountName",
			"actor_effective_username",
		],
	};
	const bases = [
		process ? "index=windows EventCode=1" : "index=YOUR_INDEX",
		"SELECT * FROM events WHERE",
		process ? "SecurityEvent | where EventID == 4688" : "YOUR_TABLE",
		process ? "#event_simpleName=ProcessRollup2" : "*",
		process ? "DeviceProcessEvents" : "YOUR_TABLE",
		process
			? "dataset = xdr_data | filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START"
			: "dataset = YOUR_DATASET",
	];
	return bases.map((base, i) => {
		const mappings = tree.fields.map((f) => [
			f,
			process && i >= 2 && Object.hasOwn(map, f) ? map[f][i - 2] : f,
		]);
		const names = new Map(mappings.map(([a, b]) => [a, b]));
		const expr = tree.render(
			({ field, op, val }) => {
				const f = names.get(field)!;
				const pattern =
					(["startswith", "equals"].includes(op) ? "^" : "") +
					val.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&") +
					(["endswith", "equals"].includes(op) ? "$" : "");
				if (i === 1)
					return (
						'"' +
						f +
						'" IMATCHES ' +
						"'" +
						(pattern.startsWith("^") ? "" : ".*") +
						pattern.replaceAll("'", "''") +
						(pattern.endsWith("$") ? "" : ".*") +
						"'"
					);
				if (i === 3) return f + "=/" + pattern + "/i";
				if (i === 5)
					return "lowercase(" + f + ") ~= " + JSON.stringify(pattern);
				return (
					"tostring(['" +
					f +
					"']) " +
					(op === "equals" ? "=~" : op) +
					" " +
					JSON.stringify(val)
				);
			},
			(s) => (i === 3 ? "NOT (" + s + ")" : "not (" + s + ")"),
			i === 3,
		);
		const query =
			base +
			["\n| where ", " ", "\n| where ", "\n| ", "\n| where ", "\n| filter "][
				i
			] +
			(i === 0 ? tree.spl : expr) +
			(i === 1 ? " LAST 24 HOURS" : "");
		return { query, mappings, process };
	});
}

export function fixtures(tree: Tree) {
	const base = Object.fromEntries(tree.fields.map((k) => [k, "other"]));
	const rows: Obj[] = [
		base,
		{},
		Object.fromEntries(tree.atoms.map((a) => [a.field, a.val])),
	];
	const joined = { ...base };
	for (const { field, val, op } of tree.atoms) {
		if (rows.length > 160) break;
		joined[field] =
			op === "startswith" ? val + joined[field] : joined[field] + val;
		rows.push(
			{ [field]: val },
			{ ...rows[2], [field]: val },
			{ ...rows[2], [field]: "other" },
		);
	}
	rows.push(joined);
	return [true, false].flatMap((expected) => {
		let row = rows.find((o) => tree.test(o) === expected);
		for (let seed = 0; !row && seed < 12; seed++) {
			const buckets = new Map<string, Atom[]>();
			for (const atom of tree.plan(expected, seed)) {
				const items = buckets.get(atom.field) || [];
				items.push(atom);
				buckets.set(atom.field, items);
			}
			const event = Object.fromEntries(
				[...buckets].map(([key, items]) => {
					const get = (op: string) =>
						items.filter((a) => a.op === op).map((a) => a.val);
					const start =
						get("startswith").sort((a, b) => b.length - a.length)[0] || "";
					const end =
						get("endswith").sort((a, b) => b.length - a.length)[0] || "";
					return [
						key,
						get("equals")[0] ||
							[start, ...get("contains"), end].filter(Boolean).join(" "),
					];
				}),
			);
			if (tree.test(event) === expected) row = event;
			else {
				const prefixed = Object.fromEntries(
					Object.entries(event).map(([k, v]) => [k, "lab" + v]),
				);
				if (tree.test(prefixed) === expected) row = prefixed;
			}
		}
		return row ? [{ ...row, _expected: expected }] : [];
	});
}

export function replayLab(
	a: Tree,
	b: Tree | undefined,
	input: string,
	key: string,
	minutes: number,
	limit: number,
	exclude: string,
) {
	if (
		!key ||
		!Number.isInteger(minutes) ||
		minutes < 1 ||
		minutes > 1440 ||
		!Number.isInteger(limit) ||
		limit < 1 ||
		limit > 50000
	)
		bad("Key / 1–1440 min / 1–50000");
	const stats = simulate(a.text, input);
	const events: Obj[] = input.trim().startsWith("[")
		? JSON.parse(input)
		: input
				.trim()
				.split(/\r?\n/)
				.filter((x) => x.trim())
				.map((x) => JSON.parse(x));
	const order = events
		.map((o, i) => ({ o, id: i + 1, time: Date.parse(String(o._time)) }))
		.sort((x, y) => x.time - y.time);
	const groups = new Map<string, { q: number[]; head: number }>();
	const alerts: { entity: string; ids: number[]; end: number }[] = [];
	const removed: number[] = [],
		invalid: number[] = [];
	const except = exclude.trim() ? JSON.parse(exclude) : {};
	if (!except || Array.isArray(except) || typeof except !== "object")
		bad("JSON object");
	const pairs = Object.entries(except);
	let lost = 0,
		fp = 0,
		checked = 0,
		failed = 0;
	for (const { o, id, time } of order) {
		const match = a.test(o);
		if (typeof o._expected === "boolean") {
			checked++;
			if (match !== o._expected) failed++;
		}
		const second = b?.test(o);
		if (!match && !second) continue;
		if (
			pairs.length &&
			pairs.every(([f, v]) => Object.hasOwn(o, f) && o[f] === v)
		) {
			if (match) {
				removed.push(id);
				if (o._label === "malicious") lost++;
				if (o._label === "benign") fp++;
			}
			continue;
		}
		const entity = Object.hasOwn(o, key) ? String(o[key] ?? "").trim() : "";
		if (
			!entity ||
			!Number.isFinite(time) ||
			!/(Z|[+-]\d\d:\d\d)$/.test(String(o._time))
		) {
			invalid.push(id);
			continue;
		}
		const g = groups.get(entity) ?? { q: [], head: 0 };
		groups.set(entity, g);
		while (
			g.head < g.q.length &&
			time - Date.parse(String(events[g.q[g.head] - 1]._time)) > minutes * 60000
		)
			g.head++;
		if (match && !b) g.q.push(id);
		if (
			(!b || second) &&
			g.q.length - g.head >= limit &&
			(!b ||
				Date.parse(String(events[g.q[g.head + limit - 1] - 1]._time)) < time)
		) {
			alerts.push({ entity, ids: g.q.slice(g.head), end: id });
			g.q = [];
			g.head = 0;
		}
		if (b && match) g.q.push(id);
	}
	return { stats, alerts, removed, invalid, lost, fp, checked, failed };
}
