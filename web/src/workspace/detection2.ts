import { parse } from "csv-parse/browser/esm/sync";
import { compile, fixtures } from "./sigma.ts";
type Row = Record<string, string | number | boolean | null>;
type Tree = ReturnType<typeof compile>;
const aliases: Record<string, string[]> = {
	Image: [
		"Image",
		"Image",
		"NewProcessName",
		"ImageFileName",
		"FolderPath",
		"action_process_image_path",
	],
	ParentImage: [
		"ParentImage",
		"ParentImage",
		"ParentProcessName",
		"ParentBaseFileName",
		"InitiatingProcessFolderPath",
		"actor_process_image_path",
	],
	CommandLine: [
		"CommandLine",
		"CommandLine",
		"CommandLine",
		"CommandLine",
		"ProcessCommandLine",
		"action_process_image_command_line",
	],
	User: [
		"User",
		"username",
		"SubjectUserName",
		"UserName",
		"AccountName",
		"actor_effective_username",
	],
	Computer: [
		"Computer",
		"Computer",
		"Computer",
		"ComputerName",
		"DeviceName",
		"agent_hostname",
	],
	DestinationIp: [
		"DestinationIp",
		"destinationip",
		"DestinationIp",
		"RemoteAddressIP4",
		"RemoteIP",
		"action_remote_ip",
	],
	DestinationPort: [
		"DestinationPort",
		"destinationport",
		"DestinationPort",
		"RemotePort",
		"RemotePort",
		"action_remote_port",
	],
	SourceIp: [
		"SourceIp",
		"sourceip",
		"SourceIp",
		"LocalAddressIP4",
		"LocalIP",
		"action_local_ip",
	],
	DestinationHostname: [
		"DestinationHostname",
		"DestinationHostname",
		"DestinationHostname",
		"DomainName",
		"RemoteUrl",
		"action_external_hostname",
	],
	QueryName: [
		"QueryName",
		"QueryName",
		"QueryName",
		"DomainName",
		"RemoteUrl",
		"action_dns_query_name",
	],
	EventID: ["EventCode", "EventID", "EventID", "EventID", "EventID", "EventID"],
};
function source(tree: Tree) {
	const c = tree.rule.logsource.category;
	if (c === "network_connection" || c === "dns_query") {
		const dns = c === "dns_query";
		return [
			"index=windows EventCode=" + (dns ? 22 : 3),
			"events",
			"WindowsEvent | where EventID == " +
				(dns ? 22 : 3) +
				" | evaluate bag_unpack(EventData)",
			dns
				? "#event_simpleName=DnsRequest"
				: "#event_simpleName=NetworkConnectIP4",
			"DeviceNetworkEvents",
			dns
				? "dataset = xdr_data | filter event_type = ENUM.NETWORK"
				: "dataset = xdr_data | filter event_type = ENUM.NETWORK",
		];
	}
	if (tree.rule.logsource.product === "windows" && c === "process_creation")
		return [
			"index=windows EventCode=1",
			"events",
			"SecurityEvent | where EventID == 4688",
			"#event_simpleName=ProcessRollup2",
			'DeviceProcessEvents | where ActionType == "ProcessCreated"',
			"dataset = xdr_data | filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START",
		];
	if (tree.rule.logsource.service === "security")
		return [
			"index=windows sourcetype=WinEventLog:Security",
			"events",
			"SecurityEvent",
			"YOUR_SOURCE",
			"YOUR_TABLE",
			"dataset = YOUR_DATASET",
		];
	return [
		"index=YOUR_INDEX",
		"events",
		"YOUR_TABLE",
		"YOUR_SOURCE",
		"YOUR_TABLE",
		"dataset = YOUR_DATASET",
	];
}
export function convert(
	tree: Tree,
	i: number,
	custom: Record<string, string> = {},
) {
	const base = source(tree)[i],
		net = ["network_connection", "dns_query"].includes(
			tree.rule.logsource.category,
		);
	const mapping = Object.fromEntries(
		tree.fields.map((f) => {
			let mapped = Object.hasOwn(aliases, f) ? aliases[f][i] : f;
			if (net && i === 4 && f === "Image")
				mapped = "InitiatingProcessFolderPath";
			if (net && i === 5 && f === "Image") mapped = "actor_process_image_path";
			if (tree.rule.logsource.service === "security" && i === 2 && f === "User")
				mapped = "TargetUserName";
			if (Object.hasOwn(custom, f)) mapped = custom[f];
			if (
				typeof mapped !== "string" ||
				!/^\w{1,100}$/.test(mapped) ||
				/^\d/.test(mapped)
			)
				throw Error("Field · " + f);
			return [f, mapped];
		}),
	);
	const expr = tree.render(
		({ field, op, val }) => {
			const f = mapping[field];
			const regex =
				(["equals", "startswith"].includes(op) ? "^" : "") +
				val.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
				(["equals", "endswith"].includes(op) ? "$" : "");
			if (i === 0)
				return (
					"match(lower(coalesce(tostring('" +
					f +
					'\'), "")), ' +
					JSON.stringify(regex) +
					")"
				);
			if (i === 1)
				return (
					'"' +
					f +
					'" IMATCHES ' +
					"'" +
					(regex.startsWith("^") ? "" : ".*") +
					regex.replaceAll("'", "''") +
					(regex.endsWith("$") ? "" : ".*") +
					"'"
				);
			if (i === 3) return f + "=/" + regex.replaceAll("/", "\\/") + "/i";
			if (i === 5)
				return "lowercase(to_string(" + f + ")) ~= " + JSON.stringify(regex);
			return (
				"tostring(['" +
				f +
				"']) " +
				(op === "equals" ? "=~" : op) +
				" " +
				JSON.stringify(val)
			);
		},
		(s) => ([0, 1, 3].includes(i) ? "NOT" : "not") + " (" + s + ")",
		[0, 1, 3].includes(i),
	);
	const prefix = [
		base + " earliest=-24h latest=now\n| where ",
		"SELECT * FROM events WHERE ",
		base + "\n| where TimeGenerated >= ago(24h)\n| where ",
		base + "\n| ",
		base + "\n| where Timestamp >= ago(24h)\n| where ",
		base + "\n| filter ",
	][i];
	const query = prefix + expr + (i === 1 ? " LAST 24 HOURS" : "");
	const count =
		i === 1
			? query.replace("SELECT *", "SELECT COUNT(*) AS hits")
			: query +
				"\n| " +
				[
					"stats count AS hits",
					"",
					"summarize hits=count()",
					"count(as=hits)",
					"summarize hits=count()",
					"comp count() as hits",
				][i];
	return {
		mapping,
		query,
		count,
		unmapped: tree.fields.filter(
			(f) => !Object.hasOwn(aliases, f) && !Object.hasOwn(custom, f),
		),
	};
}
function read(input: string) {
	if (input.length > 5000000) throw Error("5 MB");
	const text = input.trim();
	let rows: Row[];
	if (text.startsWith("[")) rows = JSON.parse(text);
	else if (text.startsWith("{")) {
		try {
			const o = JSON.parse(text);
			rows = o.events || [o];
		} catch {
			rows = text
				.split(/\r?\n/)
				.filter(Boolean)
				.map((x) => JSON.parse(x));
		}
	} else
		rows = parse(text, { columns: true, skip_empty_lines: true, bom: true });
	if (!Array.isArray(rows) || !rows.length || rows.length > 20000)
		throw Error("1–20 000");
	for (const r of rows)
		if (
			!r ||
			typeof r !== "object" ||
			Array.isArray(r) ||
			Object.values(r).some((x) => x !== null && typeof x === "object")
		)
			throw Error("Flat JSON / CSV");
	return rows;
}
export type Params = {
	yaml: string;
	input: string;
	vendor: number;
	override: string;
	except: string;
	group: string;
	minutes: number;
	minimum: number;
	generate?: boolean;
};
export function evaluate(p: Params) {
	const tree = compile(p.yaml);
	const custom = JSON.parse(p.override.trim() || "{}"),
		exclude = JSON.parse(p.except.trim() || "{}");
	for (const x of [custom, exclude])
		if (!x || Array.isArray(x) || typeof x !== "object")
			throw Error("JSON object");
	const keys = Object.keys(exclude);
	if (
		keys.some(
			(k) =>
				!k ||
				k.startsWith("_") ||
				!["string", "number", "boolean"].includes(typeof exclude[k]),
		)
	)
		throw Error("Exception fields");
	if (
		!Number.isInteger(p.minutes) ||
		p.minutes < 1 ||
		p.minutes > 1440 ||
		!Number.isInteger(p.minimum) ||
		p.minimum < 1 ||
		p.minimum > 20000 ||
		!/^\w+$/.test(p.group)
	)
		throw Error("1–1440 min · 1–20000");
	const drafts = Array.from({ length: 6 }, (_, i) =>
		convert(tree, i, i === p.vendor ? custom : {}),
	);
	const mapped = drafts[p.vendor].mapping;
	const records = p.generate
		? (fixtures(tree).map((o, i) => ({
				_time: new Date(Date.UTC(2026, 0, 1, 10, i)).toISOString(),
				Computer: "LAB",
				...o,
			})) as Row[])
		: p.input.trim()
			? read(p.input)
			: [];
	const stats = () => ({
		hits: 0,
		tp: 0,
		fp: 0,
		fn: 0,
		tn: 0,
		unknown: 0,
		unlabelled: 0,
	});
	const before = stats(),
		after = stats(),
		coverage = new Map(tree.fields.map((k) => [k, 0]));
	const buckets = new Map<
		string,
		{ entity: string; utc: string; ids: number[] }
	>();
	const size = p.minutes * 60000;
	let skipped = 0;
	const events = records.map((record, i) => {
		const row = { ...record };
		for (const k of new Set([...tree.fields, p.group, ...keys])) {
			const f =
				mapped[k] || (Object.hasOwn(aliases, k) ? aliases[k][p.vendor] : k);
			if (!Object.hasOwn(row, k) && Object.hasOwn(row, f) && k !== "__proto__")
				row[k] = row[f];
		}
		const populated = tree.fields.filter(
			(k) => Object.hasOwn(row, k) && row[k] != null && String(row[k]).trim(),
		);
		for (const k of populated) coverage.set(k, coverage.get(k)! + 1);
		const match = tree.test(row),
			removed =
				match &&
				keys.length > 0 &&
				keys.every(
					(k) =>
						Object.hasOwn(row, k) &&
						row[k] != null &&
						String(row[k]) === String(exclude[k]),
				);
		const active = match && !removed;
		function score(s: ReturnType<typeof stats>, hit: boolean) {
			if (hit) s.hits++;
			if (row._label === "malicious")
				return hit ? (s.tp++, "TP") : (s.fn++, "FN");
			if (row._label === "benign") return hit ? (s.fp++, "FP") : (s.tn++, "TN");
			s.unlabelled++;
			if (hit) s.unknown++;
			return hit ? "HIT" : "MISS";
		}
		const first = score(before, match),
			last = score(after, active);
		const when = String(
			row._time ||
				row.TimeGenerated ||
				row.Timestamp ||
				row.UtcTime ||
				row.utc ||
				"",
		);
		const ms = /(Z|[+-]\d\d:?\d\d)$/i.test(when) ? Date.parse(when) : NaN;
		const entity = Object.hasOwn(row, p.group)
			? String(row[p.group] ?? "")
			: "";
		const utc = Number.isFinite(ms) ? new Date(ms).toISOString() : "";
		if (active) {
			if (entity && utc) {
				const start = new Date(Math.floor(ms / size) * size).toISOString(),
					k = JSON.stringify([entity, start]);
				const bucket = buckets.get(k) || { utc: start, entity, ids: [] };
				bucket.ids.push(i + 1);
				buckets.set(k, bucket);
			} else skipped++;
		}
		return { id: i + 1, first, last, removed, active, utc, entity, row };
	});
	const rule = tree.rule;
	const tags = (Array.isArray(rule.tags) ? rule.tags : [])
		.map(String)
		.filter((x: string) => /^attack\.t\d{4}(\.\d{3})?$/i.test(x))
		.map((x: string) => x.slice(7).toUpperCase()) as string[];
	const checks: [string, number, boolean][] = [
		["metadata", 10, !!(rule.description && rule.author && rule.level)],
		[
			"source",
			10,
			!!(
				rule.logsource.product &&
				(rule.logsource.category || rule.logsource.service)
			),
		],
		["attack", 10, !!tags.length],
		["unused", 10, !tree.unused.length],
		[
			"fp",
			10,
			Array.isArray(rule.falsepositives) &&
				rule.falsepositives.some(
					(x: unknown) =>
						typeof x === "string" && x.trim() && !/^unknown$/i.test(x),
				),
		],
		["fields", 15, [...coverage.values()].every((x) => x > 0)],
		["labels", 15, after.tp + after.fn > 0 && after.tn + after.fp > 0],
		["positive", 10, after.tp > 0 && after.fn === 0],
		["negative", 10, after.tn > 0 && after.fp === 0],
	];
	return {
		title: String(rule.title),
		tags,
		fields: [...coverage],
		checks,
		quality: checks.reduce((s, [, n, ok]) => s + (ok ? n : 0), 0),
		before,
		after,
		events,
		skipped,
		alerts: [...buckets.values()].filter((b) => b.ids.length >= p.minimum),
		drafts,
		unused: tree.unused,
	};
}
