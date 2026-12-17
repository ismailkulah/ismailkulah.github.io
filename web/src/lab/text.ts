import { parse } from "csv-parse/browser/esm/sync";
import { parseAllDocuments } from "yaml";
import { analyze } from "../soc/analyze.ts";
export type Source = { name: string; text: string };
type Obj = Record<string, unknown>;
const schemas: Record<string, string[]> = {
	evtx: [
		"EventId",
		"TimeCreated",
		"Computer",
		"Channel",
		"RecordNumber",
		"Provider",
		"PayloadData1",
		"PayloadData2",
		"PayloadData3",
	],
	prefetch: ["ExecutableName", "RunCount", "LastRun", "Hash", "SourceFile"],
	amcache: [
		"FullPath|FullPathLowerCase|Path",
		"SHA1|FileId",
		"Publisher",
		"ProductName",
		"BinaryType",
		"FileSize",
	],
	shimcache: [
		"Path|FileName",
		"CacheEntryPosition|EntryPosition",
		"LastModifiedTimeUTC|LastModifiedTime",
		"ControlSet",
		"Executed",
	],
	registry: [
		"KeyPath|Key",
		"ValueName",
		"ValueData|ValueData1",
		"LastWriteTimestamp|KeyLastWriteTimestamp",
		"HivePath",
	],
	lnk: [
		"LocalPath|TargetIDAbsolutePath|RelativePath|NetworkPath",
		"Arguments",
		"DriveSerialNumber",
		"TargetCreated",
		"TargetModified",
		"SourceFile",
	],
	jumplist: [
		"AppId|AppIdDescription",
		"Path|LocalPath|TargetIDAbsolutePath",
		"AccessCount",
		"LastModified",
		"SourceFile",
	],
	shellbags: [
		"AbsolutePath|Path",
		"UserName",
		"LastWriteTime|LastWriteTimeUTC",
		"HiveType",
		"Slot",
	],
	recycle: [
		"FileName|OriginalPath",
		"DeletedOn|DeletedTime",
		"FileSize|OriginalSize",
		"SourceFile",
	],
	zeek: [
		"conn_state",
		"ts",
		"uid",
		"id.orig_h",
		"id.resp_h",
		"id.resp_p",
		"service",
		"duration",
		"orig_bytes",
		"resp_bytes",
	],
	"zeek-dns": [
		"query",
		"ts",
		"uid",
		"id.orig_h",
		"answers",
		"TTLs",
		"rcode_name",
		"qtype_name",
	],
	"zeek-http": [
		"method",
		"ts",
		"uid",
		"host",
		"uri",
		"status_code",
		"user_agent",
		"resp_mime_types",
	],
	"zeek-tls": [
		"version",
		"ts",
		"uid",
		"server_name",
		"cipher",
		"validation_status",
		"established",
		"id.resp_h",
	],
};
function records(text: string): Obj[] {
	const s = text.trim().replace(/^\ufeff/, "");
	if (s.startsWith("[")) {
		const a = JSON.parse(s);
		if (!Array.isArray(a)) throw Error();
		return a;
	}
	if (s.startsWith("{"))
		return s
			.split(/\r?\n/)
			.filter(Boolean)
			.map((x) => JSON.parse(x));
	if (/^#fields\t/m.test(s)) {
		let keys: string[] = [];
		const result: Obj[] = [];
		for (const line of s.split(/\r?\n/)) {
			if (line.startsWith("#fields\t")) keys = line.split("\t").slice(1);
			else if (line && !line.startsWith("#")) {
				const a = line.split("\t");
				if (keys.length !== a.length) throw Error();
				result.push(Object.fromEntries(keys.map((k, i) => [k, a[i]])));
			}
		}
		return result;
	}
	return parse(s, {
		columns: true,
		skip_empty_lines: true,
		bom: true,
		delimiter: s.split("\n")[0].includes("\t") ? "\t" : ",",
	});
}
const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
function get(o: Obj, keys: string) {
	for (const k of keys.split("|")) {
		const key = Object.keys(o).find((x) => norm(x) === norm(k));
		if (key && o[key] != null && o[key] !== "")
			return typeof o[key] === "object"
				? JSON.stringify(o[key])
				: String(o[key]);
	}
	return "";
}
function date(s: string) {
	if (!s) return "";
	const n = /^\d{10}(\.\d+)?$/.test(s)
		? Number(s) * 1000
		: /^\d{4}-\d\d-\d\d[ T]\d\d:\d\d/.test(s)
			? Date.parse(
					s.replace(" ", "T") + (/Z$|[+-]\d\d:\d\d$/i.test(s) ? "" : "Z"),
				)
			: NaN;
	return Number.isFinite(n) ? new Date(n).toISOString() : "";
}
export function examine(id: string, files: Source[]) {
	const rows: (string | number)[][] = [],
		skipped: string[] = [];
	let columns: string[] = [],
		total = 0;
	const add = (...r: (string | number)[]) => {
		if (rows.length >= 50000) throw Error();
		rows.push(r);
	};
	if (id === "cross-ioc") {
		if (files.length < 2) throw Error();
		const map = new Map<string, Map<string, string>>();
		for (const f of files) {
			const r = analyze("ioc", f.text);
			for (const [k, v, , lines] of r.rows) {
				const key = JSON.stringify([k, v]);
				if (!map.has(key)) map.set(key, new Map());
				map.get(key)!.set(f.name, String(lines));
			}
		}
		columns = ["IOC", "Value", "Files", "Source · line"];
		total = map.size;
		for (const [key, m] of map)
			if (m.size > 1) {
				const [k, v] = JSON.parse(key);
				add(k, v, m.size, [...m].map(([f, l]) => f + " · " + l).join("\n"));
			}
	} else if (["sigma", "attack"].includes(id)) {
		columns =
			id === "attack"
				? ["Technique", "Title", "Rule ID", "Source"]
				: ["Title", "Check", "Details", "Source"];
		for (const f of files)
			for (const doc of parseAllDocuments(f.text)) {
				total++;
				const source = f.name + " #" + total;
				if (doc.errors.length) {
					add("—", "YAML", doc.errors[0].message, source);
					continue;
				}
				const rule = doc.toJS({ maxAliasCount: 0 });
				const title = String(rule?.title || "—");
				if (id === "attack") {
					const tags = Array.isArray(rule?.tags)
						? rule.tags
								.map(String)
								.filter((x: string) => /^attack\.t\d{4}(\.\d{3})?$/i.test(x))
						: [];
					if (!tags.length) skipped.push(source);
					for (const tag of new Set<string>(tags))
						add(
							tag.slice(7).toUpperCase(),
							title,
							String(rule.id || "—"),
							source,
						);
					continue;
				}
				const d = rule?.detection,
					c = d?.condition;
				const issues = [];
				if (!rule?.title) issues.push("title");
				if (
					!rule?.logsource ||
					typeof rule.logsource !== "object" ||
					!Object.keys(rule.logsource).length
				)
					issues.push("logsource");
				if (
					!d ||
					typeof d !== "object" ||
					!Object.keys(d).some((k) => k !== "condition")
				)
					issues.push("detection");
				if (typeof c !== "string" || !c.trim()) issues.push("condition");
				else if (/^[\w-]+(?:\s+(?:and|or)\s+[\w-]+)*$/i.test(c.trim())) {
					for (const k of c.trim().split(/\s+(?:and|or)\s+/i))
						if (!Object.hasOwn(d, k) || k === "condition")
							issues.push("unknown " + k);
				} else issues.push("manual condition review");
				add(
					title,
					issues.length ? "REVIEW" : "BASIC OK",
					issues.join(", ") || String(c),
					source,
				);
			}
	} else {
		const all = files.flatMap((f) =>
			records(f.text).map((o, i) => ({ o, ref: f.name + " #" + (i + 1) })),
		);
		if (!all.length || all.length > 50000) throw Error();
		total = all.length;
		const procs = new Map<string, string>();
		const pg = (o: Obj) =>
			[get(o, "Computer"), get(o, "ProcessGuid")].join("/").toLowerCase();
		if (id === "sysmon")
			for (const { o } of all)
				if (get(o, "EventId") === "1" && get(o, "ProcessGuid"))
					procs.set(pg(o), get(o, "Image"));
		const fields = schemas[id];
		columns =
			id === "superline"
				? ["UTC", "Field", "Event / path", "Host", "Source"]
				: id === "sysmon"
					? [
							"Event ID",
							"ProcessGuid",
							"Parent",
							"Image",
							"Target",
							"UTC",
							"Source",
						]
					: [...fields.map((k) => k.split("|")[0]), "Source"];
		if (id === "registry" || id === "lnk" || id === "amcache")
			columns.unshift("Review");
		if (id === "prefetch") columns.unshift("Run UTC");
		for (const { o, ref } of all) {
			if (id === "superline") {
				let found = false;
				for (const [k, v] of Object.entries(o))
					if (
						/^(ts|time|timestamp|timecreated|utctime|lastrun|previousrun\d+|lastmodified(timeutc)?|deletedon|lastwritetimestamp|targetcreated|targetmodified|lastwritetime)$/i.test(
							k,
						)
					) {
						const utc = date(String(v));
						if (!utc) continue;
						found = true;
						add(
							utc,
							k,
							get(
								o,
								"EventId|ExecutableName|Path|FileName|query|uid|Image|KeyPath",
							),
							get(o, "Computer|host|id.orig_h"),
							ref,
						);
					}
				if (!found) skipped.push(ref);
			} else if (id === "sysmon") {
				const guid = get(o, "ProcessGuid");
				if (!guid) {
					skipped.push(ref);
					continue;
				}
				add(
					get(o, "EventId"),
					guid,
					get(o, "ParentImage") ||
						procs.get(
							[get(o, "Computer"), get(o, "ParentProcessGuid")]
								.join("/")
								.toLowerCase(),
						) ||
						"",
					get(o, "Image") || procs.get(pg(o)) || "",
					get(
						o,
						"TargetFilename|DestinationIp|QueryName|TargetObject|CommandLine",
					),
					date(get(o, "UtcTime|TimeCreated")),
					ref,
				);
			} else {
				const r = fields.map((k) => get(o, k));
				if (!r[0]) {
					skipped.push(ref);
					continue;
				}
				if (id.startsWith("zeek")) r[1] = date(r[1]) || r[1];
				if (id === "registry")
					r.unshift(
						/\\(runonce|run|winlogon|services)(\\|$)/i.test(r[0])
							? "Autostart context"
							: "—",
					);
				if (id === "lnk")
					r.unshift(r[0].startsWith("\\\\") ? "UNC" : r[1] ? "Arguments" : "—");
				if (id === "amcache")
					r.unshift(
						/^(0000)?[a-f0-9]{40}$/i.test(r[1]) ? "SHA-1 candidate" : "—",
					);
				if (id === "prefetch") {
					const times = Object.keys(o)
						.filter((k) => /^(lastrun|previousrun\d+)$/i.test(k))
						.map((k) => date(String(o[k])))
						.filter(Boolean);
					for (const time of times.length ? times : ["—"]) add(time, ...r, ref);
				} else add(...r, ref);
			}
		}
		if (["superline", "prefetch"].includes(id))
			rows.sort((a, b) => String(a[0]).localeCompare(String(b[0])));
	}
	return { columns, rows, total, skipped };
}
