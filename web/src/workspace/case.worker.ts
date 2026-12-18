import { analyze as mail } from "../mail";
import { analyze } from "../soc/analyze";
import { digest } from "../lab/binary";
self.onmessage = async ({ data }) => {
	try {
		const files: File[] = data.files;
		if (!files.length || new Set(files.map(f=>f.name)).size!==files.length || files.length > 30 || files.reduce((n, f) => n + f.size, 0) > 20000000)
			throw Error();
		const evidence = [],
			findings = [],
			timeline = [],
			links = [],
			attachments = [],
			skipped = [];
		const techniques = new Set<string>();const indicators = new Map<string, Set<string>>();
		for (const f of files) {
			const buf = await f.arrayBuffer();
			evidence.push({ name: f.name, bytes: f.size, sha256: await digest(buf) });
			let s = "";
			if (/\.eml$/i.test(f.name)) {
				const m = await mail(buf, data.tr);
				if(m.links.some(x=>x.type==='a'||x.type==='text'))techniques.add('T1566.002')
if(m.files.length)techniques.add('T1566.001')
findings.push({
					file: f.name,
					identity: m.identity,
					findings: m.findings,
					auth: m.auth,
					limits: m.limits,
				});
				links.push(...m.links);
				attachments.push(...m.files);
				for (const hop of m.route)
					if (hop.utc) timeline.push([hop.utc, f.name, hop.raw]);
				s = [
					m.text,
					...m.links.map((l) => l.target),
					...m.files.map((x) => x.sha256),
					...m.headers.map((h) => h.value),
				].join("\n");
			} else if (/\.(csv|txt|log|jsonl?|ndjson)$/i.test(f.name))
				s = new TextDecoder("utf-8", { fatal: true }).decode(buf);
			else skipped.push(f.name);
			if (s.trim()) {
				if (s.length > 2000000 || s.split("\n").length > 20000) throw Error();
				for (const [kind, v] of analyze("ioc", s).rows) {
					const k = kind + " " + v;
					if (!indicators.has(k)) indicators.set(k, new Set());
					indicators.get(k)!.add(f.name);
				}
				for (const [utc, n, line] of analyze("timeline", s).rows)
					timeline.push([utc, f.name + " #" + n, line]);
			}
		}
		const iocs = [...indicators]
			.map(([value, set]) => ({ value, files: [...set] }))
			.sort((a, b) => b.files.length - a.files.length);
		self.postMessage({
			evidence,
			candidateTechniques:[...techniques],findings,
			links,
			attachments,
			iocs,
			timeline: timeline.sort((a, b) =>
				String(a[0]).localeCompare(String(b[0])),
			),
			hashOnly: skipped,
		});
	} catch {
		self.postMessage(null);
	}
};
