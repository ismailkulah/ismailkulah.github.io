import { compile, drafts, fixtures, replayLab } from "./sigma";
import { parse } from "yaml";
self.onmessage = ({ data: d }) => {
	try {
		if (d.mode === "diff") {
			const read = (s: string) => {
				if (s.length > 100000) throw Error("100 KB");
				const r = parse(s, { maxAliasCount: 0 });
				if (!r?.detection) throw Error("detection");
				return r;
			};
			const a = read(d.old),
				b = read(d.a);
			const changes = [...new Set([...Object.keys(a), ...Object.keys(b)])]
				.filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]))
				.map((k) => [k, a[k], b[k]]);
			let impact = null;
			if (d.input.trim()) {
				try {
					const stats = [d.old, d.a].map(
						(s) =>
							replayLab(compile(s), undefined, d.input, "Computer", 5, 1, "")
								.stats.hits,
					);
					const [x, y] = stats.map((ids) => new Set(ids));
					impact = {
						added: stats[1].filter((id) => !x.has(id)),
						removed: stats[0].filter((id) => !y.has(id)),
					};
				} catch (e) {
					impact = String(e);
				}
			}
			self.postMessage({ changes, impact });
			return;
		}
		const a = compile(d.a);
		if (d.mode === "generate") {
			const rows = fixtures(a).map((o, i) => ({
				...(a.fields.includes("_time")
					? {}
					: { _time: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString() }),
				...(a.fields.includes("Computer") ? {} : { Computer: "LAB-01" }),
				...o,
			}));
			self.postMessage({ rows });
			return;
		}
		if (d.mode === "convert") {
			self.postMessage({
				drafts: drafts(a),
				preview: d.input.trim()
					? replayLab(a, undefined, d.input, "Computer", 5, 1, "").stats.hits
					: null,
			});
			return;
		}
		self.postMessage(
			replayLab(
				a,
				d.b.trim() ? compile(d.b) : undefined,
				d.input,
				d.key,
				+d.window,
				+d.limit,
				d.exclude,
			),
		);
	} catch (e) {
		self.postMessage({ error: String(e).slice(0, 300) });
	}
};
