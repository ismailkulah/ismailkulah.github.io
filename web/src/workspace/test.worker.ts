import { compile, simulate } from "./sigma";
self.onmessage = ({ data }) => {
	try {
		const x = compile(data.text);
		self.postMessage({
			fields: x.fields,
			source: x.rule.logsource,
			condition: x.rule.detection.condition,
			unused: x.unused,
			exceptions: x.rule.falsepositives,
			tags: Array.isArray(x.rule.tags)
				? x.rule.tags.filter((k: unknown) => /^attack\.t[0-9]/i.test(String(k)))
				: [],
			level: x.rule.level,
			status: x.rule.status,
			kql: x.kql,
			spl: x.spl,
			author: x.rule.author,
			title: x.rule.title,
			stats: data.events.trim() ? simulate(data.text, data.events) : null,
		});
	} catch (e) {
		self.postMessage({ error: String(e).slice(0, 400) });
	}
};
