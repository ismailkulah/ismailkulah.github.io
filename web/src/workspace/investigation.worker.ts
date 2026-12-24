import { analyze } from "../mail";
import { parseText, mailEvidence, type Observation } from "./investigation";
self.onmessage = async ({ data }) => {
	try {
		const rows: Observation[] = [];
		const modes = new Set<boolean>();
		function add(text: string, name: string) {
			let demo = false;
			if (text.trim().startsWith("{")) {
				try {
					const doc = JSON.parse(text);
					demo =
						doc?.demo === true ||
						doc?.sample === true ||
						doc?.example === true ||
						doc?.training === true;
				} catch {}
			}
			modes.add(demo);
			rows.push(...parseText(text, name));
		}
		for (const f of data.files as File[]) {
			if (/\.(eml|msg)$/i.test(f.name)) {
				modes.add(false);
				rows.push(mailEvidence(await analyze(await f.arrayBuffer(), data.tr)));
			} else add(await f.text(), f.name);
			if (rows.length > 3000) throw Error();
		}
		if (data.text.trim()) add(data.text, "Input");
		if (modes.size > 1) throw Error();
		self.postMessage({ rows, demo: modes.has(true) });
	} catch {
		self.postMessage(null);
	}
};
