import { analyze } from "./analyze";
import { inspect } from "./forensic";
import { fixture } from "./fixtures";
self.onmessage = async ({ data }) => {
	try {
		self.postMessage(
			data.binary
				? await inspect(
						data.id,
						data.file ? await data.file.arrayBuffer() : fixture(data.id),
					)
				: analyze(data.id, data.text, data.tr),
		);
	} catch {
		self.postMessage(null);
	}
};
