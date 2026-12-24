import type { Trace } from "./dfir";
function decompress(data: DataView) {
	const size = data.getUint32(4, true);
	if (size < 128 || size > 16777216 || data.getUint8(3) !== 4)
		throw Error("MAM04 ≤16 MiB");
	const output = new Uint8Array(size);
	let pos = 8,
		out = 0;
	const word = () => {
		const x = data.getUint16(pos, true);
		pos += 2;
		return x;
	};
	while (out < size) {
		const lengths = Array.from(
			{ length: 512 },
			(_, i) => (data.getUint8(pos + (i >> 1)) >> ((i & 1) * 4)) & 15,
		);
		pos += 256;
		const table = new Map<number, number>();
		let code = 0;
		for (let len = 1; len <= 15; len++) {
			code *= 2;
			for (let i = 0; i < 512; i++)
				if (lengths[i] === len) table.set((1 << len) + code++, i);
			if (code > 1 << len) throw Error("Huffman");
		}
		let bits = (word() << 16) | word(),
			left = 32;
		function take(n: number) {
			if (!n) return 0;
			const v = bits >>> (32 - n);
			bits <<= n;
			left -= n;
			if (left < 16) {
				bits |= word() << (16 - left);
				left += 16;
			}
			return v;
		}
		const end = Math.min(size, out + 65536);
		while (out < end) {
			let key = 1;
			while (!table.has(key)) {
				if (key >= 32768) throw Error("Huffman code");
				key = key * 2 + take(1);
			}
			const sym = table.get(key)!;
			if (sym < 256) {
				output[out++] = sym;
				continue;
			}
			const n = (sym - 256) >> 4;
			let len = sym & 15;
			if (len === 15) {
				len += data.getUint8(pos++);
				if (len === 270) {
					len = word();
					if (!len) {
						len = data.getUint32(pos, true);
						pos += 4;
					}
				}
			}
			const distance = (1 << n) + take(n);
			len += 3;
			if (distance > out || out + len > size) throw Error("MAM bounds");
			for (let j = 0; j < len; j++) {
				output[out] = output[out - distance];
				out++;
			}
		}
	}
	return output.buffer;
}
export function windows(
	raw: ArrayBuffer,
): { rows: Trace[]; skipped: number } | undefined {
	const v = new DataView(raw),
		size = raw.byteLength;
	if (size < 8) return;
	const read = (p: number, n: number, enc = "windows-1252") =>
		new TextDecoder(enc).decode(new Uint8Array(raw, p, n)).split("\0")[0];
	const wide = (p: number, n: number) => read(p, n, "utf-16le");
	const u = (p: number) => v.getUint16(p, true),
		d = (p: number) => v.getUint32(p, true);
	function ft(p: number) {
		const t = v.getBigUint64(p, true);
		return t && t < 2650467744000000000n
			? new Date(Number(t / 10000n - 11644473600000n)).toISOString()
			: "";
	}
	const rows: Trace[] = [];
	let skipped = 0;
	function add(
		utc: string,
		kind: string,
		subject: string,
		p: number,
		fields: Record<string, string>,
	) {
		if (rows.length >= 30000) throw Error("30 000 limit");
		rows.push({ utc, kind, subject, ref: "0x" + p.toString(16), fields });
	}
	const magic = read(0, 4);
	if (magic.startsWith("MAM")) {
		const buf = decompress(v);
		if (new DataView(buf).getUint32(4, true) !== 0x41434353)
			throw Error("SCCA");
		return windows(buf);
	}
	if (read(4, 4) === "SCCA") {
		const version = d(0);
		if (![17, 23, 26, 30, 31].includes(version) || size < 128 || d(12) > size)
			throw Error("Prefetch header");
		const image = wide(16, 60);
		for (let i = 0; i < (version >= 26 ? 8 : 1); i++) {
			const p = (version === 17 ? 120 : 128) + 8 * i;
			const time = ft(p);
			if (time)
				add(time, "Prefetch · " + (i ? "Previous" : "LastRun"), image, p, {
					Version: String(version),
					PathHash: d(76).toString(16),
					Slot: String(i),
				});
		}
	} else if (magic === "FILE") {
		const step = d(28);
		if (![1024, 2048, 4096].includes(step) || size % step)
			throw Error("MFT alignment");
		for (let p = 0; p < size; p += step) {
			if (read(p, 4) !== "FILE") {
				skipped++;
				continue;
			}
			const usa = u(p + 4),
				count = u(p + 6) - 1;
			if (
				!count ||
				usa + 2 * (count + 1) > step ||
				![512, 4096].includes(step / count)
			) {
				skipped++;
				continue;
			}
			let ok = true;
			for (let j = 1; j <= count; j++) {
				const end = p + (j * step) / count - 2;
				if (u(end) !== u(p + usa)) {
					ok = false;
					break;
				}
				v.setUint16(end, u(p + usa + j * 2), true);
			}
			if (!ok) {
				skipped++;
				continue;
			}
			let file = "",
				parent = "";
			const timestamps: Array<[number, string]> = [];
			for (let a = p + u(p + 20); a + 24 <= p + step && d(a) !== 0xffffffff; ) {
				const len = d(a + 4);
				if (len < 24 || a + len > p + step) {
					skipped++;
					break;
				}
				const c = a + u(a + 20),
					n = d(a + 16);
				if (!v.getUint8(a + 8) && c >= a + 24 && c + n <= a + len) {
					if (d(a) === 16 && n >= 32) timestamps.push([c, "SI"]);
					if (
						d(a) === 48 &&
						n >= 66 &&
						66 + 2 * v.getUint8(c + 64) <= n &&
						(!file || v.getUint8(c + 65) !== 2)
					) {
						file = wide(c + 66, 2 * v.getUint8(c + 64));
						parent = String(v.getBigUint64(c, true) & 0xffffffffffffn);
						timestamps.push([c + 8, "FN"]);
					}
				}
				a += len;
			}
			for (const [start, type] of timestamps)
				for (const [i, k] of [
					"Created",
					"Modified",
					"Changed",
					"Accessed",
				].entries()) {
					const time = ft(start + i * 8);
					if (time)
						add(
							time,
							"MFT · " + type + " " + k,
							type === "FN"
								? wide(start + 58, 2 * v.getUint8(start + 56))
								: file || "#" + d(p + 44),
							start + i * 8,
							{
								Record: String(d(p + 44)),
								InUse: String(!!(u(p + 22) & 1)),
								Parent: parent,
							},
						);
				}
		}
	} else if (magic === "regf") {
		const cells = new Map<number, number>();
		for (let b = 4096; b + 32 <= size && read(b, 4) === "hbin"; ) {
			const end = b + d(b + 8);
			if (end <= b + 32 || end > size) throw Error("HBIN");
			for (let p = b + 32; p < end; ) {
				const n = v.getInt32(p, true);
				if (!n || n % 8 || p + Math.abs(n) > end) throw Error("Hive cell");
				if (n < 0) cells.set(p + 4, -n - 4);
				p += Math.abs(n);
			}
			b = end;
		}
		function key(c: number) {
			const length = cells.get(c) || 0;
			if (length < 76 || read(c, 2) !== "nk" || 76 + u(c + 72) > length)
				return "";
			return u(c + 2) & 32 ? read(c + 76, u(c + 72)) : wide(c + 76, u(c + 72));
		}
		for (const [c] of cells) {
			const name = key(c);
			if (!name) continue;
			let path = name,
				cur = c;
			for (let j = 0; j < 32 && path.length < 2048; j++) {
				cur = 4100 + d(cur + 16);
				const parent = key(cur);
				if (!parent) break;
				path = parent + "\\" + path;
			}
			const fields: Record<string, string> = {
				Values: String(d(c + 36)),
				SequenceMismatch: String(d(4) !== d(8)),
			};
			const list = 4100 + d(c + 40);
			for (
				let i = 0;
				i < Math.min(32, d(c + 36), Math.floor((cells.get(list) || 0) / 4));
				i++
			) {
				const a = 4100 + d(list + 4 * i),
					len = cells.get(a) || 0;
				if (len < 20 || read(a, 2) !== "vk" || 20 + u(a + 2) > len) continue;
				const k =
					u(a + 16) & 1 ? read(a + 20, u(a + 2)) : wide(a + 20, u(a + 2));
				const n = d(a + 4) & 0x7fffffff,
					inline = d(a + 4) >>> 31,
					ptr = inline ? a + 8 : 4100 + d(a + 8);
				if (n > Math.min(1024, inline ? 4 : cells.get(ptr) || 0)) continue;
				if ([1, 2, 7].includes(d(a + 12))) fields["REG · " + k] = wide(ptr, n);
				if (d(a + 12) === 4 && n === 4) fields["REG · " + k] = String(d(ptr));
			}
			add(
				ft(c + 4),
				/\\USB(STOR)?\\/i.test(path)
					? "USB · LastWrite"
					: /\\Services\\/i.test(path)
						? "Service · LastWrite"
						: "Registry · LastWrite",
				path,
				c,
				fields,
			);
		}
	} else return;
	if (!rows.length) throw Error("No supported records");
	return { rows, skipped };
}
