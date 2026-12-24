import { decode, type Trace } from "./dfir";
import { windows } from "./artifacts";
import { inspect } from "../soc/forensic";
import { decode as packet } from "../lab/binary";
import { BinaryReader } from "@ts-evtx/core/dist/src/binary/BinaryReader.js";
import { ChunkHeader } from "@ts-evtx/core/dist/src/evtx/ChunkHeader.js";
import initSql from "sql.js";
import sqlUrl from "sql.js/dist/sql-wasm-browser.wasm?url";
import initYara, { Compiler } from "@virustotal/yara-x";

async function parse(f: File, buffer: ArrayBuffer, rule: string) {
	const bytes = new Uint8Array(buffer),
		magic = new TextDecoder().decode(bytes.slice(0, 16));
	const rows: Trace[] = [];
	let skipped = 0;
	if (rule) {
		await initYara();
		const compiler = new Compiler();
		compiler.addSource(rule);
		const rules = compiler.build(),
			scanner = rules.scanner();
		scanner.setMaxMatchesPerPattern(10);
		const result = scanner.scan(bytes);
		if (!result.valid) throw Error("YARA-X scan failed");
		for (const match of result.matches)
			rows.push({
				utc: "",
				kind: "YARA-X · MATCH",
				subject: match.identifier,
				ref: f.name,
				fields: {
					matches: JSON.stringify(match, (_, v) =>
						typeof v === "bigint" ? String(v) : v,
					),
				},
			});
		if (!rows.length)
			rows.push({
				utc: "",
				kind: "YARA-X · 0",
				subject: f.name,
				ref: "—",
				fields: {},
			});
		scanner.free();
		rules.free();
	} else if (magic.startsWith("SQLite format 3")) {
		const SQL = await initSql({ locateFile: () => sqlUrl });
		const db = new SQL.Database(bytes);
		try {
			db.run("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF");
			const firefox =
				db.exec(
					"SELECT name FROM sqlite_master WHERE type='table' AND name='moz_places'",
				).length > 0;
			const stmt = db.prepare(
				firefox
					? "SELECT v.id, v.visit_date/1000,p.url,p.title,v.visit_type FROM moz_historyvisits v JOIN moz_places p ON v.place_id=p.id ORDER BY v.visit_date DESC LIMIT 30001"
					: "SELECT v.id, v.visit_time/1000-11644473600000,u.url,u.title,v.transition FROM visits v JOIN urls u ON v.url=u.id ORDER BY v.visit_time DESC LIMIT 30001",
			);
			while (stmt.step()) {
				const [id, time, url, title, type] = stmt.get();
				rows.push({
					utc: new Date(Number(time)).toISOString(),
					kind: firefox ? "Firefox" : "Chrome / Edge",
					subject: String(url),
					ref: "#" + id,
					fields: { Title: String(title), Transition: String(type) },
				});
			}
			stmt.free();
		} finally {
			db.close();
		}
	} else if (magic.startsWith("ElfFile")) {
		for (let p = 4096; p + 65536 <= buffer.byteLength; p += 65536) {
			if (bytes[p] !== 69) continue;
			try {
				const chunk = new ChunkHeader(
					new BinaryReader(bytes.slice(p, p + 65536)),
					0,
				);
				for (const record of chunk.records()) {
					if (rows.length >= 30000) throw Error("limit");
					if (!record.verify()) {
						skipped++;
						continue;
					}
					let xml = "";
					try {
						xml = record.renderXml();
					} catch {
						skipped++;
					}
					const tag = (name: string) =>
						xml.match(
							new RegExp("<" + name + "(?: [^>]*)?>([^<]+)<", "i"),
						)?.[1] || "";
					const id = tag("EventID");
					rows.push({
						utc: record.timestampAsDate().toISOString(),
						kind: "EVTX · " + (id || "Header"),
						subject:
							[tag("Computer"), tag("Channel"), id]
								.filter(Boolean)
								.join(" · ") || f.name,
						ref: "#" + record.recordNum(),
						fields: { XML: xml.slice(0, 16384), XMLLength: String(xml.length) },
					});
				}
			} catch {
				if (rows.length >= 30000) throw Error("30 000 limit");
				skipped++;
			}
		}
	} else if (/\.(pcap|pcapng|cap)$/i.test(f.name)) {
		const ng = new DataView(buffer).getUint32(0) === 0x0a0d0d0a;
		const result = ng
			? await packet("pcapng", buffer)
			: await inspect("pcap", buffer);
		skipped = result.skipped.length;
		const flows = new Map<string, Trace>();
		for (const r of result.rows) {
			const [time, proto, s, sp, d, dp, wire, offset] = (
				ng ? [0, 4, 2, 5, 3, 6, 8, 9] : [1, 2, 3, 4, 5, 6, 9, 10]
			).map((i) => String(r[i]));
			const subject = s + ":" + sp + " → " + d + ":" + dp,
				key = proto + " " + subject;
			const row = flows.get(key) || {
				utc: time,
				subject,
				ref: offset,
				kind: "PCAP · " + proto,
				fields: { Packets: "0", Bytes: "0", Last: time, Flags: "" },
			};
			row.fields.Packets = String(+row.fields.Packets + 1);
			row.fields.Bytes = String(+row.fields.Bytes + Number(wire));
			if (time < row.utc) row.utc = time;
			if (time > row.fields.Last) row.fields.Last = time;
			if (!ng && !row.fields.Flags.split(" ").includes(String(r[7])))
				row.fields.Flags += " " + r[7];
			flows.set(key, row);
		}
		rows.push(...flows.values());
	} else return windows(buffer) ?? decode(f.name, buffer);
	if (!rows.length) throw Error("No supported records");
	return { rows, skipped };
}
self.onmessage = async ({
	data,
}: {
	data: { files: File[]; rule: string };
}) => {
	let total = 0;
	for (const [i, f] of data.files.entries()) {
		const buffer = await f.arrayBuffer();
		const hash = Array.from(
			new Uint8Array(await crypto.subtle.digest("SHA-256", buffer)),
			(b) => b.toString(16).padStart(2, "0"),
		).join("");
		const info = { name: f.name, size: f.size, hash, i };
		try {
			const result = await parse(f, buffer, data.rule);
			if (total + result.rows.length > 30000) throw Error("30 000 limit");
			total += result.rows.length;
			self.postMessage({ ...info, ...result });
		} catch (e) {
			self.postMessage({ ...info, error: String(e).slice(0, 220), rows: [] });
		}
	}
	self.postMessage({ done: true });
};
