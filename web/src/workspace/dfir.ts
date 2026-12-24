import { parse } from "csv-parse/browser/esm/sync";
type Fields = Record<string, string>;
export type Trace = {
	utc: string;
	kind: string;
	subject: string;
	ref: string;
	fields: Fields;
};
function utc(value: string) {
	const s = value
		.trim()
		.replace(" ", "T")
		.replace(/(\.\d{3})\d+/, "$1");
	if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(s)) return "";
	const time = Date.parse(s + (/Z$|[+-]\d\d:\d\d$/i.test(s) ? "" : "Z"));
	return Number.isFinite(time) ? new Date(time).toISOString() : "";
}
export function decode(name: string, buffer: ArrayBuffer) {
	const view = new DataView(buffer),
		size = view.byteLength;
	const u16 = (p: number) => view.getUint16(p, true),
		u32 = (p: number) => view.getUint32(p, true),
		u64 = (p: number) => view.getBigUint64(p, true);
	function text(p: number, n: number) {
		if (p + n > size || n % 2) throw Error("UTF-16 bounds");
		return new TextDecoder("utf-16le", { fatal: true })
			.decode(new Uint8Array(buffer, p, n))
			.split("\0")[0];
	}
	function ft(p: number) {
		const x = u64(p);
		if (!x) return "";
		return new Date(Number(x / 10000n - 11644473600000n)).toISOString();
	}
	const rows: Trace[] = [];
	let skipped = 0;
	function add(
		utc: string,
		kind: string,
		subject: string,
		ref: string,
		fields: Fields,
	) {
		if (rows.length >= 30000) throw Error("30 000 limit");
		rows.push({ utc, kind, subject, ref, fields });
	}
	if (!size) throw Error("Empty");
	if (
		size >= 20 &&
		u32(0) === 76 &&
		u32(4) === 0x21401 &&
		u32(8) === 0 &&
		u32(12) === 192 &&
		u32(16) === 0x46000000
	) {
		const flags = u32(20);
		let p = 76;
		if (flags & 1) p += 2 + u16(p);
		if (flags & 2) {
			const len = u32(p);
			if (len < 28) throw Error("LinkInfo");
			p += len;
		}
		if (p > size) throw Error("LNK bounds");
		const fields: Fields = {
			Flags: "0x" + flags.toString(16),
			TargetSizeLow: String(u32(52)),
		};
		for (const [i, k] of [
			"Description",
			"RelativePath",
			"WorkingDir",
			"Arguments",
			"Icon",
		].entries())
			if (flags & (4 << i)) {
				const n = u16(p);
				p += 2;
				fields[k] =
					flags & 128
						? text(p, 2 * n)
						: new TextDecoder("windows-1252").decode(
								new Uint8Array(buffer, p, n),
							);
				p += flags & 128 ? n * 2 : n;
			}
		for (const [i, k] of ["Created", "Accessed", "Modified"].entries()) {
			const when = ft(28 + 8 * i);
			if (when)
				add(
					when,
					"LNK · Target" + k,
					fields.RelativePath || name,
					"0x" + (28 + 8 * i).toString(16),
					fields,
				);
		}
		if (!rows.length)
			add("", "LNK", fields.RelativePath || name, "0x0", fields);
	} else if (size >= 24 && (u64(0) === 1n || u64(0) === 2n)) {
		const v = u64(0) === 2n;
		const path = text(v ? 28 : 24, v ? u32(24) * 2 : 520);
		if (!path) throw Error("$I path");
		add(ft(16), "Recycle · $I", path, "0x0", {
			Size: String(u64(8)),
			Version: String(u64(0)),
		});
	} else if (
		/^(\$J|.*\.usn)$/i.test(name) ||
		(size >= 60 && [2, 3].includes(u16(4)) && u16(6) === 0)
	) {
		for (let p = 0; p < size; ) {
			if (size - p < 8) {
				if (new Uint8Array(buffer, p).some(Boolean)) throw Error("USN tail");
				break;
			}
			if (u64(p) === 0n) {
				p += 8;
				continue;
			}
			const len = u32(p);
			if (len < 8 || len % 8 || p + len > size) throw Error("USN @ " + p);
			const extra = u16(p + 4) === 3 ? 16 : 0;
			if (!extra && u16(p + 4) !== 2) {
				skipped++;
				p += len;
				continue;
			}
			if (len < 60 + extra) throw Error("USN length");
			const off = u16(p + 58 + extra),
				n = u16(p + 56 + extra);
			if (off < 60 + extra || off + n > len || !n) throw Error("USN name");
			const flags = u32(p + 40 + extra);
			const reason = Object.entries({
				1: "Overwrite",
				2: "Extend",
				256: "Create",
				512: "Delete",
				4096: "RenameOld",
				8192: "RenameNew",
				32768: "BasicInfo",
				2147483648: "Close",
			})
				.filter(([k]) => flags & Number(k))
				.map(([, v]) => v)
				.join(" + ");
			add(
				ft(p + 32 + extra),
				"USN · " + (reason || "V" + u16(p + 4)),
				text(p + off, n),
				"0x" + p.toString(16),
				{
					FRN: extra
						? u64(p + 8)
								.toString(16)
								.padStart(16, "0") +
							u64(p + 16)
								.toString(16)
								.padStart(16, "0")
						: String(u64(p + 8)),
					ParentFRN: extra
						? u64(p + 24)
								.toString(16)
								.padStart(16, "0") +
							u64(p + 32)
								.toString(16)
								.padStart(16, "0")
						: String(u64(p + 16)),
					USN: String(u64(p + 24 + extra)),
					Reason: "0x" + flags.toString(16),
				},
			);
			p += len;
		}
	} else {
		const raw = new TextDecoder("utf-8", { fatal: true }).decode(buffer).trim();
		if (raw.includes("\0")) throw Error("Binary format");
		const data = raw.startsWith("[")
			? JSON.parse(raw)
			: raw.startsWith("{")
				? raw
						.split(/\r?\n/)
						.filter(Boolean)
						.map((s) => JSON.parse(s))
				: parse(raw, {
						columns: true,
						skip_empty_lines: true,
						delimiter: raw.split("\n", 1)[0].includes("\t") ? "\t" : ",",
					});
		if (!Array.isArray(data) || !data.length || data.length > 30000)
			throw Error("1–30000");
		for (const [i, o] of data.entries()) {
			if (!o || typeof o !== "object" || Array.isArray(o))
				throw Error("Record " + (i + 1));
			const fields = Object.fromEntries(
				Object.entries(o).map(([k, v]) => [
					k,
					typeof v === "object" && v !== null
						? JSON.stringify(v)
						: String(v ?? ""),
				]),
			);
			const get = (keys: string) =>
				keys
					.split("|")
					.map((k) => fields[k])
					.find(Boolean) || "";
			const subject = get(
				"TaskName|DeviceID|InstanceId|ServiceName|Image|ExecutableName|FullPath|FullPathLowerCase|AbsolutePath|LocalPath|TargetIDAbsolutePath|OriginalPath|Path|FileName|KeyPath|ServiceName|URL|Url|EventID|EventId|CommandLine",
			);
			const tag = fields.TaskName
				? "Task"
				: fields.InstanceId || fields.DeviceID
					? "USB"
					: fields.ServiceName
						? "Service"
						: "";
			let found = false;
			for (const [k, v] of Object.entries(fields)) {
				if (
					!v ||
					!/^(_time|TimeGenerated|Timestamp|TimeCreated|UtcTime|LastRun|PreviousRun\d+|LastModified(TimeUTC|Time)?|LastWrite(Time(UTC)?|Timestamp)|KeyLastWriteTimestamp|Deleted(On|Time)|Target(Created|Modified|Accessed)|Created0x(10|30)|LastModified0x(10|30)|LastRecordChange0x(10|30)|LastAccess0x(10|30)|LastVisitTime|LinkDate|LastWrite)$/i.test(
						k,
					)
				)
					continue;
				const ts = utc(v);
				if (!ts) {
					skipped++;
					continue;
				}
				add(
					ts,
					tag ? tag + " · " + k : k,
					subject || name,
					"#" + (i + 1),
					fields,
				);
				found = true;
			}
			if (!found && subject)
				add("", tag || "Inventory", subject, "#" + (i + 1), fields);
			else if (!found) skipped++;
		}
	}
	if (!rows.length) throw Error("No supported records");
	return { rows, skipped };
}
export function demoFiles() {
	const make = (n: number, p: number) => {
		const b = new ArrayBuffer(n),
			d = new DataView(b);
		d.setBigUint64(
			p,
			(BigInt(Date.parse("2026-01-12T09:05:00Z")) + 11644473600000n) * 10000n,
			true,
		);
		return d;
	};
	const path = "C:\\Lab\\demo.exe";
	function write(d: DataView, p: number, s: string) {
		for (let i = 0; i < s.length; i++)
			d.setUint16(p + 2 * i, s.charCodeAt(i), true);
	}
	const r = make(28 + 2 * (path.length + 1), 16);
	r.setBigUint64(0, 2n, true);
	r.setBigUint64(8, 4096n, true);
	r.setUint32(24, path.length + 1, true);
	write(r, 28, path);
	const u = make(80, 32);
	u.setUint32(0, 80, true);
	u.setUint16(4, 2, true);
	u.setUint32(40, 512, true);
	u.setUint16(56, 16, true);
	u.setUint16(58, 60, true);
	write(u, 60, "demo.exe");
	const l = make(78 + path.length * 2, 28);
	l.setUint32(0, 76, true);
	l.setUint32(4, 0x21401, true);
	l.setUint8(12, 192);
	l.setUint8(19, 70);
	l.setUint32(20, 136, true);
	l.setUint16(76, path.length, true);
	write(l, 78, path);
	l.setBigUint64(28, l.getBigUint64(28, true) - 3000000000n, true);
	return [
		new File([l.buffer], "demo.lnk"),
		new File([u.buffer], "$J"),
		new File([r.buffer], "$I123.exe"),
		new File(
			[
				"TimeCreated,Computer,EventId,Image\n2026-01-12T09:01:00Z,LAB-07,4688," +
					path,
			],
			"evtx.csv",
		),
		new File(
			[
				"ExecutableName,RunCount,LastRun,PreviousRun0\ndemo.exe,2,2026-01-12 09:03:00,2026-01-12 09:01:00",
			],
			"prefetch.csv",
		),
		new File(["FullPath,Publisher\n" + path + ",Example"], "amcache.csv"),
	];
}
