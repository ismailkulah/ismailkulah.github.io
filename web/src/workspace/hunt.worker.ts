import { hunt, readEvents } from "./hunt";
self.onmessage = ({ data }) => {
	try {
		const events = readEvents(data.raw);
		self.postMessage({ events, results: hunt(events, data.watch) });
	} catch (e) {
		self.postMessage({ error: String(e).slice(0, 200) });
	}
};
