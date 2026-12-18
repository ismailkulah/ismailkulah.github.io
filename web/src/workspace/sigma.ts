import { parse } from "yaml";
type Obj = Record<string, unknown>;
type Node = {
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
