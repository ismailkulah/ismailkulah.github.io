const hex = (x: number) => "0x" + x.toString(16);
export async function digest(raw: ArrayBuffer) {
	return Array.from(
		new Uint8Array(await crypto.subtle.digest("SHA-256", raw)),
		(b) => b.toString(16).padStart(2, "0"),
	).join("");
}
export async function decode(id: string, raw: ArrayBuffer) {
	const v = new DataView(raw),
		b = new Uint8Array(raw);
	let little = true,
		total = 0;
	const u = (p: number) => v.getUint16(p, little),
		d = (p: number) => v.getUint32(p, little);
	const rows: (string | number)[][] = [],
		skipped: number[] = [];
	let columns: string[] = [];
	function add(...cells: (string | number)[]) {
		if (rows.length >= 50000) throw Error();
		rows.push(cells);
	}
	if (id === "pcapng") {
		columns = [
			"UTC",
			"Interface",
			"Source",
			"Destination",
			"Protocol",
			"Sport",
			"Dport",
			"Captured",
			"Wire",
			"Offset",
		];
		const interfaces: { link: number; res: number; offset: number }[] = [];
		if (d(0) !== 0x0a0d0d0a) throw Error();
		for (let p = 0; p < b.length; ) {
			if (d(p) === 0x0a0d0d0a) {
				little = v.getUint32(p + 8, true) === 0x1a2b3c4d;
				if (d(p + 8) !== 0x1a2b3c4d) throw Error();
				interfaces.length = 0;
			}
			const type = d(p),
				len = d(p + 4),
				end = p + len - 4;
			if (len < 12 || len % 4 || end + 4 > b.length || d(end) !== len)
				throw Error();
			if (type === 1) {
				if (len < 20) throw Error();
				const iface = { link: u(p + 8), res: 1e6, offset: 0 };
				for (let a = p + 16; a + 4 <= end; ) {
					const k = u(a),
						n = u(a + 2);
					if (!k) break;
					if (a + 4 + n > end) throw Error();
					if (k === 9 && n === 1) {
						const x = b[a + 4];
						iface.res = x & 128 ? 2 ** (x & 127) : 10 ** x;
					}
					if (k === 14 && n === 8)
						iface.offset = Number(v.getBigInt64(a + 4, little));
					a += 4 + Math.ceil(n / 4) * 4;
				}
				interfaces.push(iface);
			} else if (type === 6) {
				if (len < 32) throw Error();
				total++;
				const index = d(p + 8),
					iface = interfaces[index],
					size = d(p + 20),
					stop = p + 28 + size;
				if (!iface || stop > end) throw Error();
				let ip = p + 42;
				const net = (x: number) => v.getUint16(x, false);
				if (ip + 4 <= stop && net(ip - 2) === 0x8100) ip += 4;
				const h = (b[ip] & 15) * 4;
				if (
					iface.link !== 1 ||
					ip + 20 > stop ||
					net(ip - 2) !== 2048 ||
					b[ip] >> 4 !== 4 ||
					h < 20 ||
					ip + h > stop ||
					net(ip + 2) < h
				)
					skipped.push(total);
				else {
					const ts =
						(d(p + 12) * 4294967296 + d(p + 16)) / iface.res + iface.offset;
					const proto = b[ip + 9],
						port =
							[6, 17].includes(proto) &&
							!(net(ip + 6) & 8191) &&
							ip + h + 4 <= stop &&
							net(ip + 2) >= h + 4;
					add(
						new Date(ts * 1000).toISOString(),
						index,
						b.slice(ip + 12, ip + 16).join("."),
						b.slice(ip + 16, ip + 20).join("."),
						proto === 6 ? "TCP" : proto === 17 ? "UDP" : proto,
						port ? net(ip + h) : "—",
						port ? net(ip + h + 2) : "—",
						size,
						d(p + 24),
						hex(p),
					);
				}
			} else if (type === 2 || type === 3) skipped.push(++total);
			p += len;
		}
	} else {
		const pe = d(60),
			opt = pe + 24,
			n = u(pe + 6),
			sections = opt + u(pe + 20),
			wide = u(opt) === 523;
		if (
			u(0) !== 23117 ||
			d(pe) !== 17744 ||
			(!wide && u(opt) !== 267) ||
			!n ||
			n > 96 ||
			sections + 40 * n > b.length
		)
			throw Error();
		const dir = opt + (wide ? 112 : 96),
			idx = id === "imports" ? 1 : 4;
		if (dir > sections) throw Error();
		const entry = dir + 8 * idx;
		if (d(dir - 4) > idx && entry + 8 > sections) throw Error();
		const start = d(dir - 4) > idx ? d(entry) : 0,
			size = start ? d(entry + 4) : 0;
		function resolve(rva: number) {
			for (let s = sections; s < sections + n * 40; s += 40) {
				const delta = rva - d(s + 12);
				if (delta >= 0 && delta < d(s + 16) && delta + d(s + 20) < b.length)
					return delta + d(s + 20);
			}
			throw Error();
		}
		function str(pos: number) {
			let end = pos;
			while (end < b.length && end - pos < 1024 && b[end]) end++;
			if (end >= b.length || b[end]) throw Error();
			return new TextDecoder().decode(b.subarray(pos, end));
		}
		if (id === "imports") {
			columns = ["DLL", "Symbol", "Ordinal", "IAT RVA", "Thunk offset"];
			if (size > 1048576) throw Error();
			for (let x = 0; x + 20 <= size; x += 20) {
				const pos = resolve(start + x);
				if (!d(pos + 12)) break;
				const name = str(resolve(d(pos + 12))),
					iat = d(pos + 16),
					source = d(pos) || iat;
				for (let k = 0; k < 65536; k += wide ? 8 : 4) {
					const offset = resolve(source + k),
						value = wide ? v.getBigUint64(offset, true) : BigInt(d(offset));
					if (!value) break;
					const ordinal = value & (wide ? 1n << 63n : 1n << 31n);
					add(
						name,
						ordinal ? "—" : str(resolve(Number(value)) + 2),
						ordinal ? Number(value & 65535n) : "—",
						hex(iat + k),
						hex(offset),
					);
				}
			}
		} else {
			columns = [
				"Offset",
				"Revision",
				"Type",
				"Bytes",
				"SHA-256 · certificate payload",
			];
			if (start + size > b.length) throw Error();
			for (let p = start; p < start + size; ) {
				const length = d(p);
				if (length < 8 || p + length > start + size || rows.length > 255)
					throw Error();
				add(
					hex(p),
					hex(u(p + 4)),
					u(p + 6) === 2 ? "PKCS#7" : hex(u(p + 6)),
					length,
					await digest(raw.slice(p + 8, p + length)),
				);
				p += Math.ceil(length / 8) * 8;
			}
		}
		total = rows.length;
	}
	return { columns, rows, skipped, total };
}
