import { fixture } from "../soc/fixtures";
export function helloCapture() {
	const word = (n: number) => [n >> 8, n & 255],
		pack = (a: number[]) => [...word(a.length), ...a],
		ascii = (s: string) => [...new TextEncoder().encode(s)];
	const name = ascii("portal.example.org");
	const ext = [
		0,
		0,
		...pack(pack([0, ...pack(name)])),
		0,
		43,
		0,
		5,
		4,
		3,
		4,
		3,
		3,
		0,
		16,
		0,
		5,
		0,
		3,
		2,
		104,
		50,
		0,
		10,
		0,
		4,
		0,
		2,
		0,
		29,
		0,
		13,
		0,
		4,
		0,
		2,
		4,
		3,
	];
	const hello = [
		3,
		3,
		...Array(32).fill(0),
		0,
		0,
		4,
		19,
		1,
		19,
		2,
		1,
		0,
		...pack(ext),
	];
	const payload = [22, 3, 1, ...pack([1, 0, ...pack(hello)])];
	const b = new Uint8Array(94 + payload.length),
		v = new DataView(b.buffer);
	b.set(new Uint8Array(fixture("pcap")));
	v.setUint32(32, b.length - 40, true);
	v.setUint32(36, b.length - 40, true);
	v.setUint16(56, 40 + payload.length);
	b[87] = 24;
	b.set(payload, 94);
	return new File([b], "hello.pcap");
}
export function sampleNetwork(i: number) {
	const zeek = {
		ts: 1704067200,
		"id.orig_h": "10.0.0.7",
		"id.resp_h": "203.0.113.8",
		"id.resp_p": 443,
		proto: "tcp",
	};
	const eve = {
		timestamp: "2024-01-01T00:05:00Z",
		src_ip: "10.0.0.7",
		dest_ip: "203.0.113.8",
		dest_port: 443,
		proto: "TCP",
	};
	if (i === 0)
		return [
			helloCapture(),
			new File(
				[
					JSON.stringify({
						...eve,
						event_type: "tls",
						src_ip: "192.0.2.1",
						dest_ip: "198.51.100.2",
						tls: {
							sni: "portal.example.org",
							subject: "CN=portal.example.org",
							issuerdn: "CN=Lab CA",
							notafter: "2023-12-01T00:00:00Z",
						},
					}),
				],
				"eve.json",
			),
		];
	const rows =
		i === 1
			? Array.from({ length: 6 }, (_, j) => ({
					...zeek,
					ts: zeek.ts + 60 * j,
					uid: "C" + j,
					orig_bytes: 140,
					resp_bytes: 360,
				}))
			: i === 2
				? [
						{
							...zeek,
							proto: "udp",
							"id.resp_p": 53,
							query: "a".repeat(43) + ".example.org",
							rcode_name: "NXDOMAIN",
							qtype_name: "TXT",
						},
					]
				: [
						{
							...eve,
							event_type: "flow",
							flow_id: 24,
							flow: { bytes_toserver: 18000000, bytes_toclient: 8000 },
						},
						{
							...eve,
							event_type: "alert",
							flow_id: 24,
							alert: { signature: "LAB · review upload" },
						},
					];
	return [
		new File(
			[rows.map((x) => JSON.stringify(x)).join("\n")],
			i === 3 ? "eve.json" : "zeek.log",
		),
	];
}
