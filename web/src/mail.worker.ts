import { analyze } from "./mail";
import { makeScanner } from "./mail-pro";
self.onmessage = async ({ data }) => {
	try {
		const scan = await makeScanner(data.rule || "");
		const r = await analyze(data.raw, data.tr, scan);
		self.postMessage(r);
	} catch {
		self.postMessage(null);
	}
};
