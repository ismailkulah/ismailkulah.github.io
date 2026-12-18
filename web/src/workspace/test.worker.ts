import { compile, simulate } from "./sigma";
self.onmessage = ({ data }) => {
	try {
		const x = compile(data.text);
		self.postMessage({
			fields: x.fields,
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
