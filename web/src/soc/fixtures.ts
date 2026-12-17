export function fixture(id: string) {
	const b = new Uint8Array(id === "pcap" ? 94 : 1024),
		v = new DataView(b.buffer);
	const u = (p: number, x: number) => v.setUint16(p, x, true),
		d = (p: number, x: number) => v.setUint32(p, x, true);
	if (id === "pe") {
		u(0, 0x5a4d);
		d(60, 128);
		d(128, 0x4550);
		u(132, 0x8664);
		u(134, 1);
		u(148, 240);
		u(152, 0x20b);
		d(168, 4096);
		b.set(new TextEncoder().encode(".text"), 392);
		d(404, 4096);
		d(408, 512);
		d(412, 512);
		d(428, 0x60000020);
	} else if (id === "pcap") {
		d(0, 0xa1b2c3d4);
		u(4, 2);
		u(6, 4);
		d(16, 65535);
		d(20, 1);
		d(24, 1704067200);
		d(32, 54);
		d(36, 54);
		b[52] = 8;
		b[54] = 69;
		b[57] = 40;
		b[63] = 6;
		b.set([192, 0, 2, 1, 198, 51, 100, 2, 192, 0, 1, 187], 66);
		b[86] = 80;
		b[87] = 2;
	} else if (id === "mft") {
		d(0, 0x454c4946);
		u(4, 48);
		u(6, 3);
		u(20, 56);
		u(22, 1);
		d(24, 248);
		d(28, 1024);
		d(44, 42);
		u(48, 9);
		u(510, 9);
		u(1022, 9);
		d(56, 16);
		d(60, 72);
		d(72, 48);
		u(76, 24);
		d(128, 48);
		d(132, 112);
		d(144, 82);
		u(148, 24);
		d(152, 5);
		b[216] = 8;
		for (const p of [80, 160])
			for (let i = 0; i < 32; i += 8)
				v.setBigUint64(p + i, 133485408000000000n, true);
		Array.from("demo.txt").forEach((c, i) => {u(218 + i * 2, c.charCodeAt(0))});
		d(240, 0xffffffff);
	} else
		b.set(new TextEncoder().encode("sample.example.org\0\0D\0E\0M\0O\0-\0A\0"));
	return b.buffer;
}
