const hex = (n: number) => "0x" + n.toString(16).toUpperCase();
export async function inspect(id: string, raw: ArrayBuffer) {
	const b = new Uint8Array(raw),
		v = new DataView(raw);
	if (!b.length || b.length > 32 * 1024 * 1024) throw Error();
	const u = (p: number) => v.getUint16(p, true),
		d = (p: number) => v.getUint32(p, true);
	const sha256 = Array.from(
		new Uint8Array(await crypto.subtle.digest("SHA-256", raw)),
		(x) => x.toString(16).padStart(2, "0"),
	).join("");
	const rows: (number | string)[][] = [],
		skipped: number[] = [];
	let total = 0,
		columns: string[] = [];
	function add(...r: (number | string)[]) {
		if (rows.length >= 50000) throw Error();
		rows.push(r);
	}
	if (id === "pe") {
		const p = d(60);
		if (u(0) !== 0x5a4d || p < 64 || d(p) !== 0x4550) throw Error();
		const n = u(p + 6),
			size = u(p + 20),
			opt = p + 24;
		if (
			!n ||
			n > 96 ||
			size < 64 ||
			![0x10b, 0x20b].includes(u(opt)) ||
			opt + size + n * 40 > b.length
		)
			throw Error();
		columns = [
			"Section",
			"Machine",
			"RVA",
			"Virtual size",
			"Raw offset",
			"Bytes",
			"R/W/X",
			"Entropy",
			"Entry RVA",
			"COFF UTC",
		];
		for (let i = 0; i < n; i++) {
			const s = opt + size + i * 40,
				len = d(s + 16),
				pos = d(s + 20),
				flags = d(s + 36);
			if (pos + len > b.length) throw Error();
			const hist = new Uint32Array(256);
			for (const x of b.subarray(pos, pos + len)) hist[x]++;
			const h = hist.reduce(
				(sum, x) => (x ? sum - (x / len) * Math.log2(x / len) : sum),
				0,
			);
			add(
				new TextDecoder().decode(b.subarray(s, s + 8)).split("\0")[0],
				hex(u(p + 4)),
				hex(d(s + 12)),
				d(s + 8),
				hex(pos),
				len,
				(flags & 0x40000000 ? "R" : "-") +
					(flags & 0x80000000 ? "W" : "-") +
					(flags & 0x20000000 ? "X" : "-"),
				h.toFixed(3),
				hex(d(opt + 16)),
				d(p + 8) ? new Date(d(p + 8) * 1000).toISOString() : "—",
			);
		}
		total = n;
	} else if (id === "pcap") {
		const magic = d(0),
			little = [0xa1b2c3d4, 0xa1b23c4d].includes(magic);
		if (!little && ![0xd4c3b2a1, 0x4d3cb2a1].includes(magic)) throw Error();
		const read = (i: number) => v.getUint32(i, little);
		if ((read(20) & 65535) !== 1 || v.getUint16(4, little) !== 2) throw Error();
		const unit = [0xa1b23c4d, 0x4d3cb2a1].includes(magic) ? 1e6 : 1000;
		columns = [
			"#",
			"UTC",
			"Protocol",
			"Source",
			"Src port",
			"Destination",
			"Dst port",
			"TCP flags",
			"Captured",
			"Wire",
			"Offset",
		];
		for (let start = 24; start < b.length; ) {
			const off = start,
				len = read(off + 8),
				end = off + 16 + len;
			if (end > b.length || ++total > 100000) throw Error();
			start = end;
			let ip = off + 30;
			if (ip + 4 <= end && v.getUint16(ip - 2) === 0x8100) ip += 4;
			const h = (b[ip] & 15) * 4,
				transport = ip + h,
				proto = b[ip + 9];
			if (
				ip + 20 > end ||
				v.getUint16(ip - 2) !== 2048 ||
				b[ip] >> 4 !== 4 ||
				h < 20 ||
				transport > end ||
				v.getUint16(ip + 2) < h
			) {
				skipped.push(total);
				continue;
			}
			const port =
				[6, 17].includes(proto) &&
				!(v.getUint16(ip + 6) & 8191) &&
				transport + 4 <= end &&
				v.getUint16(ip + 2) >= h + 4;
			const addr = (i: number) => b.subarray(i, i + 4).join(".");
			add(
				total,
				new Date(
					read(off) * 1000 + Math.floor(read(off + 4) / unit),
				).toISOString(),
				proto === 6
					? "TCP"
					: proto === 17
						? "UDP"
						: proto === 1
							? "ICMP"
							: proto,
				addr(ip + 12),
				port ? v.getUint16(transport) : "—",
				addr(ip + 16),
				port ? v.getUint16(transport + 2) : "—",
				port &&
					proto === 6 &&
					transport + 14 <= end &&
					v.getUint16(ip + 2) >= h + 14
					? hex(b[transport + 13])
					: "—",
				len,
				read(off + 12),
				hex(off),
			);
		}
	} else if (id === "mft") {
		if (b.length % 1024) throw Error();
		columns = [
			"MFT #",
			"Offset",
			"State",
			"Name",
			"Parent #",
			"Source",
			"Created UTC",
			"Modified UTC",
			"MFT UTC",
			"Access UTC",
		];
		for (let p = 0; p < b.length; p += 1024) {
			total++;
			if (d(p) !== 0x454c4946 || u(p + 6) !== 3) {
				skipped.push(total);
				continue;
			}
			const a = p + u(p + 4),
				end = p + d(p + 24);
			if (
				a < p + 42 ||
				a + 6 > p + 510 ||
				end > p + 1024 ||
				u(a) !== u(p + 510) ||
				u(a) !== u(p + 1022)
			) {
				skipped.push(total);
				continue;
			}
			v.setUint16(p + 510, u(a + 2), true);
			v.setUint16(p + 1022, u(a + 4), true);
			const dates = (o: number) =>
				[0, 8, 16, 24].map((i) => {
					const x = v.getBigUint64(o + i, true);
					return x
						? new Date(Number(x / 10000n) - 11644473600000).toISOString()
						: "—";
				});
			let si: string[] | undefined;
			const files: { name: string; parent: string; times: string[] }[] = [];
			let s = p + u(p + 20);
			if (s < p + 42) {
				skipped.push(total);
				continue;
			}
			for (; s + 24 <= end && d(s) !== 0xffffffff; ) {
				const type = d(s),
					length = d(s + 4),
					val = s + u(s + 20),
					size = d(s + 16);
				if (length < 24 || s + length > end) break;
				if (!b[s + 8] && val >= s + 24 && val + size <= s + length) {
					if (type === 16 && size >= 32) si = dates(val);
					if (type === 48 && size >= 66 + b[val + 64] * 2)
						files.push({
							name: new TextDecoder("utf-16le").decode(
								b.subarray(val + 66, val + 66 + b[val + 64] * 2),
							),
							parent: String(v.getBigUint64(val, true) & 0xffffffffffffn),
							times: dates(val + 8),
						});
				}
				s += length;
			}
			if (!files.length || s + 4 > end || d(s) !== 0xffffffff) {
				skipped.push(total);
				continue;
			}
			for (const f of files)
				for (const [key, times] of [
					["$FN", f.times],
					["$SI", si],
				] as const)
					if (times)
						add(
							d(p + 44),
							hex(p),
							u(p + 22) & 1 ? "in use" : "unallocated",
							f.name,
							f.parent,
							key,
							...times,
						);
		}
		if (!rows.length) throw Error();
	} else if (id === "strings") {
		columns = ["Offset", "Encoding", "Bytes", "Text"];
		for (const step of [1, 2])
			for (let i = 0; i < b.length; ) {
				const start = i;
				while (b[i] >= 32 && b[i] <= 126 && (step === 1 || b[i + 1] === 0))
					i += step;
				if (i - start >= 6 * step)
					add(
						hex(start),
						step === 1 ? "ASCII" : "UTF-16LE",
						i - start,
						new TextDecoder(step === 1 ? "ascii" : "utf-16le").decode(
							b.subarray(start, i),
						),
					);
				if (start === i) i++;
			}
		total = rows.length;
	} else throw Error();
	return { sha256, bytes: b.length, columns, rows, skipped, total };
}
