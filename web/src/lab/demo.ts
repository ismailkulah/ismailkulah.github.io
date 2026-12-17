import { fixture } from "../soc/fixtures.ts";
import { examples } from "./catalog.ts";
export function demo(id: string) {
	const file = (name: string, text: string) => new File([text], name);
	if (id === "manifest")
		return [
			file("demo.txt", "abc"),
			file(
				"checks.sha256",
				"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  demo.txt",
			),
		];
	if (id === "superline")
		return [
			file("evtx.csv", examples.evtx),
			file("prefetch.csv", examples.prefetch),
		];
	if (id === "cross-ioc")
		return [
			file("a.log", "192.0.2.1 example.org"),
			file("b.log", "192.0.2.1 example.org"),
		];
	if (examples[id]) return [file("demo.txt", examples[id])];
	const raw = id === "pcapng" ? new ArrayBuffer(136) : fixture("pe");
	const b = new Uint8Array(raw),
		v = new DataView(raw);
	const d = (p: number, x: number) => v.setUint32(p, x, true);
	if (id === "pcapng") {
		d(0, 0x0a0d0d0a);
		d(4, 28);
		d(8, 0x1a2b3c4d);
		d(12, 1);
		b.fill(255, 16, 24);
		d(24, 28);
		d(28, 1);
		d(32, 20);
		d(36, 1);
		d(40, 65535);
		d(44, 20);
		d(48, 6);
		d(52, 88);
		d(64, 1000000);
		d(68, 54);
		d(72, 54);
		b.set(new Uint8Array(fixture("pcap")).slice(40), 76);
		d(132, 88);
	} else {
		d(260, 16);
		if (id === "imports") {
			d(272, 4096);
			d(276, 40);
			d(512, 4160);
			d(524, 4144);
			d(528, 4192);
			d(576, 4224);
			b.set(new TextEncoder().encode("DEMO.dll"), 560);
			b.set(new TextEncoder().encode("DemoFunction"), 642);
		} else {
			d(296, 1024);
			d(300, 16);
			const tail = new Uint8Array([
				16, 0, 0, 0, 0, 2, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8,
			]);
			return [new File([raw, tail], "synthetic.bin")];
		}
	}
	return [new File([raw], "synthetic.bin")];
}
