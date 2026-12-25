import { evaluate } from "./detection2";
self.onmessage = ({ data }) => {
	try {
		self.postMessage({ result: evaluate(data) });
	} catch (e) {
		self.postMessage({ error: String(e).slice(0, 350) });
	}
};
