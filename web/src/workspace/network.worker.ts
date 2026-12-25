import { parseFile, assess, type NetEvent } from "./network";
self.onmessage = async ({ data }) => {
	try {
		const rows: NetEvent[] = [];
		let skipped = 0;
		for (const file of data as File[]) {
			const parsed = await parseFile(file);
			rows.push(...parsed.rows);
			skipped += parsed.skipped;
			if (rows.length > 30000) throw Error();
		}
		if (!rows.length) throw Error();
		self.postMessage({ rows: assess(rows), skipped });
	} catch {
		self.postMessage(null);
	}
};
