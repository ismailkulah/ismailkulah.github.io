import { analyze } from "./analyze";
self.onmessage = ({ data }) => {
	try {
		self.postMessage(analyze(data.id, data.text, data.tr));
	} catch {
		self.postMessage(null);
	}
};
