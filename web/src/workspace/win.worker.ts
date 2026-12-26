import { BinaryReader } from "@ts-evtx/core/dist/src/binary/BinaryReader.js";
import { ChunkHeader } from "@ts-evtx/core/dist/src/evtx/ChunkHeader.js";
import { XMLParser } from "fast-xml-parser";
import { parse } from "csv-parse/browser/esm/sync";
import { compile } from "./sigma";
import type { Row, Item } from "./win-data";
const parser = new XMLParser({
	ignoreAttributes: false,
	attributeNamePrefix: "@",
	removeNSPrefix: true,
	parseTagValue: false,
	trimValues: false,
});
self.onmessage = async ({
	data: { files, text, tr, rules },
}: {
	data: { files: File[]; text: string; tr: boolean; rules: string[] };
}) => {
	try {
		const t = (a: string, b: string) => (tr ? a : b),
			rows: Item[] = [];
		let skipped = 0,
			bytes = 0,
			unsupported = 0;
		function add(o: any, file: string, time = "") {
			if (rows.length >= 20000 || bytes > 32000000)
				throw Error("20 000 / 32 MB");
			if (!o || typeof o !== "object") {
				skipped++;
				return;
			}
			o = o.Event || o;
			const s = o.System || o.winlog || o,
				d = o.EventData || s.event_data || {};
			const r: Row = Object.create(null);
			for (const obj of new Set([o, s, d]))
				for (const [k, v] of Object.entries(obj))
					if (
						v != null &&
						!["System", "EventData", "winlog", "event_data", "Data"].includes(k)
					)
						r[k] = typeof v === "object" ? JSON.stringify(v) : String(v);
			for (const x of [d.Data || []].flat())
				if (x?.["@Name"]) r[x["@Name"]] = String(x["#text"] ?? "");
			r.EventID = String(
				s.EventID?.["#text"] ??
					s.EventID ??
					s.EventId ??
					s.Id ??
					s.event_id ??
					o.event?.code ??
					"",
			);
			if (!/^\d+$/.test(r.EventID)) {
				skipped++;
				return;
			}
			r.Provider =
				s.Provider?.["@Name"] ||
				s.ProviderName ||
				s.provider_name ||
				r.Provider ||
				"";
			r.Provider_Name = r.Provider_Name || r.Provider;
			r.Channel = s.Channel || s.LogName || s.channel || r.Provider;
			r.Computer =
				s.Computer || s.MachineName || s.computer_name || o.host?.name || "";
			const raw = String(
				s.TimeCreated?.["@SystemTime"] ||
					s.TimeGenerated ||
					s.TimeCreated ||
					o["@timestamp"] ||
					o._time ||
					o.Timestamp ||
					time,
			);
			if (raw) r._originalTime = raw;
			r._time =
				/(Z|[+-]\d\d:?\d\d)$/i.test(raw) && Number.isFinite(Date.parse(raw))
					? new Date(raw).toISOString()
					: "";
			r.SourceIp = r.SourceIp || r.IpAddress || r.ClientAddress || "";
			r.User = r.User || r.TargetUserName || r.SubjectUserName || "";
			if (r.EventID === "4688") {
				r.Image = r.NewProcessName || r.Image || "";
				r.ParentImage = r.ParentProcessName || "";
				r.ParentProcessId = r.ProcessId || "";
				r.ProcessId = r.NewProcessId || "";
			}
			r._file = file;
			const ch =
				["Sysmon", "PowerShell", "Security", "System"].find((x) =>
					new RegExp(x === "System" ? "^System$" : x, "i").test(r.Channel),
				) || "?";
			bytes += JSON.stringify(r).length;
			rows.push({
				r,
				ch,
				n: rows.length + 1,
				points: 0,
				why: [],
				ids: [],
				hits: [],
				parent: 0,
				related: [],
			});
		}
		function xml(raw: string, f: string, time = "") {
			if (/<!DOCTYPE|<!ENTITY/i.test(raw)) throw Error("XML");
			const obj = parser.parse(raw, true);
			for (const event of [obj.Events?.Event || obj.Event || []].flat())
				add(event, f, time);
		}
		function read(raw: string, f: string) {
			raw = raw.trim();
			if (raw.startsWith("<")) return xml(raw, f);
			let list;
			if (/^[\[{]/.test(raw)) {
				try {
					const o = JSON.parse(raw);
					list = o.events || o.Events?.Event || o;
				} catch {
					list = raw
						.split(/\r?\n/)
						.filter(Boolean)
						.map((x) => JSON.parse(x));
				}
			} else
				list = parse(raw, {
					columns: true,
					skip_empty_lines: true,
					bom: true,
					delimiter: raw.split("\n")[0].includes(";") ? ";" : ",",
				});
			for (const row of [list].flat()) add(row, f);
		}
		if (files.length) {
			for (const file of files) {
				const buf = new Uint8Array(await file.arrayBuffer());
				if (new TextDecoder().decode(buf.slice(0, 7)) !== "ElfFile") {
					read(
						new TextDecoder(buf[0] === 255 ? "utf-16le" : "utf-8").decode(buf),
						file.name,
					);
					continue;
				}
				for (let p = 4096; p + 65536 <= buf.length; p += 65536) {
					if (!buf[p]) continue;
					try {
						const chunk = new ChunkHeader(
							new BinaryReader(buf.slice(p, p + 65536)),
							0,
						);
						for (const rec of chunk.records()) {
							try {
								if (!rec.verify()) throw Error("record");
								xml(
									rec.renderXml(),
									file.name,
									rec.timestampAsDate().toISOString(),
								);
							} catch (e) {
								if (String(e).includes("32 MB")) throw e;
								skipped++;
							}
						}
					} catch (e) {
						if (String(e).includes("32 MB")) throw e;
						skipped++;
					}
				}
			}
		} else read(text, "Input");
		if (!rows.length || bytes > 32000000)
			throw Error(
				t(
					"Geçerli EventID yok veya boyut sınırı aşıldı.",
					"No valid EventID or size limit exceeded.",
				),
			);
		rows.sort((a, b) => (a.r._time || "Z").localeCompare(b.r._time || "Z"));
		const failures = new Map<string, Item[]>(),
			procs = new Map<string, Item>(),
			blocks = new Map<string, Item[]>(),
			sources = new Map<string, Item[]>();
		const source = (k: string, e: Item) => {
			if (!sources.has(k)) sources.set(k, []);
			sources.get(k)!.push(e);
		};
		function risk(e: Item, p: number, msg: string, id = "") {
			e.points = Math.min(100, e.points + p);
			e.why.push("+" + p + " · " + msg);
			if (id && !e.ids.includes(id)) e.ids.push(id);
		}
		for (const e of rows) {
			const { r, ch } = e,
				id = +r.EventID,
				host = r.Computer.toLowerCase(),
				key = JSON.stringify([
					host,
					r.TargetDomainName,
					r.User.toLowerCase(),
					r.SourceIp,
					r.LogonType,
				]);
			if (ch === "Security" || ch === "System") source(ch.toLowerCase(), e);
			if (ch === "Security") {
				if (
					host &&
					r.User &&
					r.User !== "-" &&
					r.LogonType &&
					r.SourceIp &&
					r.SourceIp !== "-" &&
					r._time &&
					(id === 4625 || id === 4624)
				) {
					const a = (failures.get(key) || []).filter(
						(x) => Date.parse(r._time) - Date.parse(x.r._time) <= 600000,
					);
					if (id === 4625) {
						a.push(e);
						failures.set(key, a.slice(-50));
					} else {
						const prev = a.filter((x) => x.r._time < r._time);
						if (prev.length >= 3) {
							risk(
								e,
								65,
								t(
									"10 dk içinde en az 3 ret sonrası başarı",
									"Success after ≥3 failures in 10 min",
								),
								"T1110",
							);
							e.related = prev.map((x) => x.n);
						}
						failures.delete(key);
					}
				}
				if (id === 1102)
					risk(
						e,
						75,
						t("Denetim günlüğü silindi", "Audit log cleared"),
						"T1070.001",
					);
				if ([4698, 4702].includes(id))
					risk(
						e,
						25,
						t("Görev tanımı değişti", "Task definition changed"),
						"T1053.005",
					);
				if (
					id === 4771 ||
					(id === 4776 && r.Status && !/^0x0+$|^0$/i.test(r.Status))
				)
					risk(e, 10, t("Kimlik doğrulama hatası", "Authentication failure"));
			}
			if (
				(ch === "Security" && id === 4697) ||
				(ch === "System" && id === 7045)
			)
				risk(e, 25, t("Yeni servis", "New service"), "T1543.003");
			if (ch === "PowerShell" && id === 4104) {
				source("ps_script", e);
				if (host && r.ScriptBlockId) {
					const k = JSON.stringify([host, r.ScriptBlockId]);
					if (!blocks.has(k)) blocks.set(k, []);
					blocks.get(k)!.push(e);
				}
			}
			if (ch === "Sysmon") {
				const k = (
					{
						3: "network_connection",
						11: "file_event",
						22: "dns_query",
						13: "registry_set",
						7: "image_load",
					} as Record<number, string>
				)[id];
				if (k) source(k, e);
			}
			if ((ch === "Sysmon" && id === 1) || (ch === "Security" && id === 4688)) {
				source("process_creation", e);
				if (
					/(?:winword|excel|outlook)\.exe$/i.test(r.ParentImage) &&
					/(powershell|pwsh)\.exe$/i.test(r.Image)
				)
					risk(
						e,
						55,
						t("Office → PowerShell süreç zinciri", "Office → PowerShell chain"),
						"T1059.001",
					);
			}
			if (host && r._time) {
				const k = (v: string) => JSON.stringify([host, v.toLowerCase()]);
				const create =
					(ch === "Sysmon" && id === 1) || (ch === "Security" && id === 4688);
				const ref = create
					? r.ParentProcessGuid || r.ParentProcessId
					: r.ProcessGuid;
				if (ref) e.parent = procs.get(k(ref))?.n || 0;
				if (create) {
					for (const v of [r.ProcessGuid, r.ProcessId])
						if (v) procs.set(k(v), e);
				}
			}
		}
		for (const a of blocks.values()) {
			a.sort((x, y) => +x.r.MessageNumber - +y.r.MessageNumber);
			const first = a[0];
			if (
				a.length === +first.r.MessageTotal &&
				a.every(
					(x, i) =>
						+x.r.MessageNumber === i + 1 && +x.r.MessageTotal === a.length,
				)
			) {
				first.r.ScriptBlockTextFull = a
					.map((x) => x.r.ScriptBlockText)
					.join("");
				first.related = a.slice(1).map((x) => x.n);
			} else
				first.why.push(
					t("Parça sırası doğrulanamadı", "Unverified fragment sequence"),
				);
		}
		for (const e of sources.get("ps_script") || []) {
			const script = e.r.ScriptBlockTextFull || e.r.ScriptBlockText || "";
			if (/FromBase64String|EncodedCommand/i.test(script))
				risk(
					e,
					20,
					t(
						"Kodlanmış içerik işareti. Kaynağı doğrula.",
						"Encoded content indicator. Verify origin.",
					),
					"T1059.001",
				);
			if (/Invoke-WebRequest|DownloadString|Invoke-RestMethod/i.test(script))
				risk(
					e,
					15,
					t(
						"Web isteği ifadesi. Ağ günlüğünde hedefi doğrula.",
						"Web request expression. Verify destination in network logs.",
					),
					"T1059.001",
				);
		}
		let tested = 0,
			checks = 0,
			limited = false;
		for (let i = 0; i < rules.length; i++) {
			if (!rules[i] || ![...sources.keys()].some((k) => rules[i].includes(k)))
				continue;
			try {
				const tree = compile(rules[i]),
					s = tree.rule.logsource,
					group = sources.get(s.category || s.service);
				if (!group || s.product !== "windows") continue;
				if (checks + group.length > 2500000) {
					limited = true;
					break;
				}
				checks += group.length;
				tested++;
				for (const e of group)
					if (
						tree.test(e.r) ||
						(e.r.ScriptBlockTextFull &&
							tree.test({ ...e.r, ScriptBlockText: e.r.ScriptBlockTextFull }))
					) {
						e.hits.push(i);
						if (e.hits.length === 1) risk(e, 30, "SigmaHQ");
					}
			} catch {
				unsupported++;
			}
		}
		self.postMessage({ rows, skipped, tested, unsupported, limited });
	} catch (err) {
		self.postMessage({ error: String(err).slice(0, 250) });
	}
};
