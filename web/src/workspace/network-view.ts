import type { NetEvent } from "./network";
import { sampleNetwork } from "./network-demo";
import { observation, submit } from "./investigation";
import { normalize, type Transfer } from "./intel";
const tr = document.documentElement.lang === "tr",
	t = (a: string, b: string) => (tr ? a : b);
const el = (s: string) => document.getElementById("nf-" + s)!;
const input = (s: string) => el(s) as HTMLInputElement;
const set = (s: string, v: string) => (el(s).textContent = v);
function node(box: HTMLElement, tag: string, text = "") {
	const a = document.createElement(tag);
	a.textContent = text;
	box.append(a);
	return a;
}
function button(box: HTMLElement, text: string, fn: () => void) {
	const b = node(box, "button", text);
	b.onclick = fn;
	return b;
}
function info(r: NetEvent) {
	return [
		r.ref,
		r.detail,
		r.ja3 || r.ja4
			? r.detail.startsWith("ClientHello")
				? t("Paketten hesaplandı", "Computed from packet")
				: t("Sensör bildirimi", "Sensor reported")
			: "",
		r.ja3 && "JA3 " + r.ja3,
		r.ja4 && "JA4 " + r.ja4,
		r.subject && "Subject " + r.subject,
		r.issuer && "Issuer " + r.issuer,
		r.validFrom && "From " + r.validFrom,
		r.expires && "Until " + r.expires,
		r.fingerprint && "Fingerprint / FUID " + r.fingerprint,
	]
		.filter(Boolean)
		.join("\n");
}
function title(r: NetEvent) {
	return (
		[r.utc, r.kind, r.proto].join(" · ") +
		"\n" +
		r.src +
		" [" +
		r.sport +
		"] → " +
		r.dst +
		" [" +
		r.port +
		"] · " +
		(r.bytes == null ? "—" : r.bytes + " B") +
		(r.packet ? "" : r.back == null ? " / —" : " / " + r.back + " B") +
		(r.name ? " · " + r.name : "") +
		(r.tags.length ? "\n⚑ " + r.tags.join(" · ") : "")
	);
}
export function setupNetwork(
	transfer: Transfer,
	download: (name: string, s: string) => void,
) {
	let rows: NetEvent[] = [],
		visible: NetEvent[] = [],
		worker: Worker | undefined,
		training = false,
		filter = 0,
		limit = 35,
		src = "",
		dst = "",
		host = "",
		skipped = 0;
	const filters: [string, (r: NetEvent) => boolean][] = [
		[t("Tümü", "All"), () => true],
		[t("İşaretli", "Flagged"), (r) => !!r.tags.length],
		["DNS", (r) => r.kind === "DNS"],
		["TLS", (r) => r.kind === "TLS" || !!r.ja3 || !!r.ja4],
		["HTTP", (r) => r.kind === "HTTP"],
		["Beacon", (r) => r.tags.some((x) => x.startsWith("Periodic"))],
		["Upload", (r) => r.tags.some((x) => x.startsWith("Upload"))],
		["IDS", (r) => r.tags.includes("IDS")],
	];
	function list() {
		set("events", "");
		set(
			"count",
			Math.min(limit, visible.length) +
				" / " +
				visible.length +
				" · " +
				[host, src, dst].filter(Boolean).join(" → "),
		);
		el("more").hidden = visible.length <= limit;
		for (const r of visible.slice(0, limit)) {
			const d = node(el("events"), "details");
			if (r.tags.length) d.className = "hit";
			node(d, "summary", title(r));
			node(d, "p", info(r));
		}
	}
	function render() {
		const q = input("q").value.toLowerCase().trim();
		visible = rows.filter(
			(r) =>
				(!host || host === r.src || host === r.dst) &&
				(!src || (r.src === src && r.dst === dst)) &&
				filters[filter][1](r) &&
				(!q || JSON.stringify(r).toLowerCase().includes(q)),
		);
		limit = 35;
		set("message", "");
		set("map", "");
		set("stats", "");
		set("filters", "");
		filters.forEach(([label, fn], i) =>
			button(el("filters"), label + " · " + rows.filter(fn).length, () => {
				filter = i;
				host = src = dst = "";
				render();
			}).setAttribute("aria-pressed", String(filter === i)),
		);
		const pairs = new Map<
			string,
			{ a: string; b: string; n: number; bytes: number }
		>();
		for (const r of visible) {
			const key = r.src + " " + r.dst,
				p = pairs.get(key) || { a: r.src, b: r.dst, n: 0, bytes: 0 };
			p.n++;
			p.bytes += r.bytes ?? 0;
			pairs.set(key, p);
		}
		const sorted = [...pairs.values()].sort((a, b) => b.n - a.n);
		for (const [s, n] of [
			[t("Kayıt", "Records"), visible.length],
			[t("Yön", "Directions"), pairs.size],
			[t("İşaretli", "Flagged"), visible.filter((r) => r.tags.length).length],
			[
				"DNS / TLS",
				visible.filter((r) => r.kind === "DNS").length +
					" / " +
					visible.filter((r) => r.kind === "TLS").length,
			],
		])
			node(node(el("stats"), "div", String(s)), "b", String(n));
		for (const p of sorted.slice(0, 12)) {
			const line = node(el("map"), "div");
			function choose(ip: string) {
				host = ip;
				src = dst = "";
				render();
			}
			button(line, p.a, () => choose(p.a));
			const edge = button(
				line,
				p.n + " → " + p.bytes.toLocaleString() + " B",
				() => {
					src = p.a;
					dst = p.b;
					host = "";
					render();
				},
			);
			edge.style.borderBottomWidth = 2 + (6 * p.n) / sorted[0].n + "px";
			button(line, p.b, () => choose(p.b));
		}
		if (!visible.length) set("map", t("Eşleşme yok", "No matches"));
		for (const id of ["soc", "intel", "json", "csv", "pdf"])
			input(id).disabled = !visible.length;
		list();
	}
	function reset() {
		filter = 0;
		host = src = dst = input("q").value = "";
		render();
	}
	function stop() {
		worker?.terminate();
		worker = undefined;
		rows = [];
		visible = [];
		el("body").hidden = true;
		for (const k of [
			"stats",
			"guide",
			"mode",
			"map",
			"events",
			"message",
			"state",
			"count",
			"filters",
		])
			set(k, "");
		input("q").value = "";
		host = src = dst = "";
	}
	function clear() {
		stop();
		input("text").value = input("files").value = "";
	}
	function run(files: File[], guide = "") {
		stop();
		training = !!guide;
		set("guide", guide);
		if (
			!files.length ||
			files.length > 12 ||
			files.reduce((n, f) => n + f.size, 0) > 25000000
		) {
			set("state", "1–12 · ≤ 25 MB");
			return;
		}
		const w = new Worker(new URL("./network.worker.ts", import.meta.url), {
			type: "module",
		});
		worker = w;
		set("state", t("İnceleniyor…", "Analyzing…"));
		const timer = setTimeout(() => finish(), 30000);
		function finish(data?: { rows: NetEvent[]; skipped: number }) {
			clearTimeout(timer);
			w.terminate();
			if (w !== worker) return;
			worker = undefined;
			if (!data) {
				set(
					"state",
					t(
						"Dosya biçimi, sınırlar ve zaman alanlarını kontrol et.",
						"Check format, limits and timestamps.",
					),
				);
				return;
			}
			rows = data.rows;
			skipped = data.skipped;
			set(
				"state",
				rows.length + t(" kayıt · Atlanan ", " records · Skipped ") + skipped,
			);
			set(
				"mode",
				training
					? t("EĞİTİM · SENTETİK", "TRAINING · SYNTHETIC")
					: t("YEREL VERİ", "LOCAL DATA"),
			);
			el("body").hidden = false;
			reset();
		}
		w.onmessage = (e) => finish(e.data);
		w.onerror = () => finish();
		w.postMessage(files);
	}
	const cases = [
		[
			"01　TLS",
			"JA3 / JA4",
			t(
				"ClientHello paketini aç. Parmak izlerini SNI ile karşılaştır. EVE kaydındaki sertifikanın süresi olaydan önce dolmuş. Aynı IP tek başına aynı oturumu kanıtlamaz.",
				"Open ClientHello and compare fingerprints and SNI. The EVE certificate expired before capture. A shared IP alone cannot prove session identity.",
			),
		],
		[
			"02　Zeek",
			"Beacon",
			t(
				"Altı akış 60 saniye arayla başlıyor. Beacon filtresini dene. Güncelleme servisleri de periyodik olabilir.",
				"Six flows start 60 seconds apart. Try the Beacon filter. Update services may behave similarly.",
			),
		],
		[
			"03　DNS",
			"NXDOMAIN",
			t(
				"Uzun TXT sorgusu ve başarısız yanıtı incele. Uygulama telemetrisi de uzun etiketler üretebilir.",
				"Inspect the long TXT query and failed response. Application telemetry can also generate long labels.",
			),
		],
		[
			"04　Suricata",
			"Upload / IDS",
			t(
				"18 MB çıkışı aynı flow_id ile gelen uyarıyla karşılaştır. Yetkili yedekleme olasılığını kontrol et.",
				"Compare the 18 MB transfer with the alert sharing its flow ID. Check for authorized backups.",
			),
		],
	];
	cases.forEach(([label, sub, guide], i) =>
		button(el("demos"), label + "\n" + sub, () => run(sampleNetwork(i), guide)),
	);
	el("run").onclick = () => {
		const files = Array.from(input("files").files || []);
		if (input("text").value.trim())
			files.push(new File([input("text").value], "Input"));
		run(files);
	};
	el("clear").onclick = clear;
	el("reset").onclick = reset;
	el("q").oninput = render;
	el("more").onclick = () => {
		limit += 35;
		list();
	};
	const values = (r: NetEvent) =>
		[r.src, r.dst, r.name].filter((x) => !!normalize(x));
	el("d2").onclick = () =>
		document.dispatchEvent(
			new CustomEvent("replay-events", {
				detail: {
					network: true,
					sample: training,
					items: visible.map((r) => ({
						_time: r.utc,
						Computer: r.src,
						SourceIp: r.src,
						DestinationIp: r.dst,
						DestinationPort: r.port,
						QueryName: r.name,
						Protocol: r.proto,
					})),
				},
			}),
		);
	el("soc").onclick = () => {
		if (
			visible.length > 3000 ||
			visible.reduce((n, r) => n + values(r).length, 0) > 5000
		) {
			set(
				"message",
				t(
					"Filtreyi daralt. En fazla 3.000 kayıt ve 5.000 gösterge.",
					"Narrow filter to 3,000 records and 5,000 indicators.",
				),
			);
			return;
		}
		submit(
			visible.map((r) =>
				observation(
					r.kind === "DNS" ? "DNS" : "Network",
					r.ref,
					[r.kind, r.proto, r.port, r.name, ...r.tags, r.detail].join(" · "),
					values(r),
					r.utc,
				),
			),
			training,
		);
	};
	el("intel").onclick = () => {
		const items = visible.flatMap((r) =>
			values(r).map((value) => ({
				value,
				source: "Network · " + r.kind,
				ref: r.ref,
			})),
		);
		if (items.length > 5000) {
			set(
				"message",
				t(
					"Filtreyi daralt · ≤ 5.000 gösterge",
					"Narrow filter · ≤ 5,000 indicators",
				),
			);
			return;
		}
		transfer(items, training);
	};
	el("json").onclick = () =>
		download(
			"network.json",
			JSON.stringify({ training, skipped, rows: visible }, null, 2),
		);
	el("csv").onclick = () => {
		const keys = Object.keys(visible[0]) as (keyof NetEvent)[];
		download(
			"network.csv",
			"\ufeff" +
				keys.join(",") +
				"\r\n" +
				visible
					.map((r) =>
						keys
							.map(
								(k) =>
									'"' +
									String(r[k])
										.replace(/^(\s*[=+@-])/, "'$1")
										.replaceAll('"', '""') +
									'"',
							)
							.join(","),
					)
					.join("\r\n"),
		);
	};
	el("pdf").onclick = () => {
		const box = node(document.body, "div");
		box.id = "incident-print";
		node(box, "h1", "Network Forensics Pro");
		node(
			box,
			"p",
			el("mode").textContent +
				" · UTC · " +
				Math.min(300, visible.length) +
				" / " +
				visible.length,
		);
		for (const r of visible.slice(0, 300))
			node(box, "p", title(r) + "\n" + info(r));
		try {
			window.print();
		} finally {
			box.remove();
		}
	};
	return clear;
}
