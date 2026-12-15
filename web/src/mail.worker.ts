import { analyze } from "./mail";
self.onmessage = async ({ data }) => {
	try {
		self.postMessage(await analyze(data.raw, data.tr));
	} catch {
		self.postMessage(null);
	}
};
