import index from "./index.json";
import { telemetry, alarm, profiles, platforms, query, replay } from "./engine";
const tr = document.documentElement.lang === "tr";
const t = (a: string, b: string) => (tr ? a : b);
const el = (id: string) => document.getElementById(id)!;
const input = (id: string) => el(id) as HTMLInputElement;
const select = (id: string) => el(id) as HTMLSelectElement;
const write = (id: string, s: string) => (el(id).textContent = s);
const link = (container: string, text: string, url: string) => {
	const a = document.createElement("a");
	a.href = url;
	a.textContent = text + " ↗";
	a.target = "_blank";
	a.rel = "noopener noreferrer";
	el(container).append(a);
};
const card = (id: string, s: string) => {
	const d = document.createElement("div");
	d.className = "entry";
	d.textContent = s;
	el(id).append(d);
	return d;
};
const button = (
	id: string,
	title: string,
	click: () => void,
	selected = false,
) => {
	const b = document.createElement("button");
	b.textContent = title;
	b.onclick = click;
	b.setAttribute("aria-pressed", String(selected));
	el(id).append(b);
	return b;
};
const { matrices, rules, revision } = index;
type Tech = (typeof matrices)[number]["techniques"][number];
const translations: Record<string, string> = {
	"initial-access": "Ortamda ilk erişimin nasıl elde edildiğini inceler.",
	execution: "Kod veya komut çalıştırma davranışlarını kapsar.",
	persistence:
		"Yeniden başlatma ve oturum değişimlerinden sonra erişimin sürmesini inceler.",
	"privilege-escalation": "Daha yüksek yetkilerin elde edilmesiyle ilgilidir.",
	stealth: "Faaliyetin olağan işlemler arasında gizlenmesini inceler.",
	"defense-impairment":
		"Güvenlik denetimlerinin ve kayıt mekanizmalarının işlev kaybını kapsar.",
	"credential-access":
		"Hesap ve oturum bilgilerinin izinsiz edinilmesini inceler.",
	discovery:
		"Sistem, hesap ve ağ hakkında bilgi toplama faaliyetlerini kapsar.",
	"lateral-movement": "Bir sistemden diğerine erişim hareketlerini inceler.",
	collection: "Hedef verilerin bir araya getirilmesini inceler.",
	"command-and-control":
		"Etkilenen sistem ile dış kontrol noktaları arasındaki iletişimi kapsar.",
	exfiltration: "Verinin yetki sınırları dışına aktarılmasını inceler.",
	impact:
		"Veri veya hizmetlerin bütünlüğüne ve erişilebilirliğine yönelik etkileri inceler.",
	reconnaissance: "Hedefe ilişkin ön bilgi toplama faaliyetlerini kapsar.",
	"resource-development":
		"Operasyon için hesap ve altyapı hazırlanmasını inceler.",
	"defense-evasion": "Güvenlik kontrollerinden gizlenme davranışlarını kapsar.",
	evasion: "Endüstriyel izleme sistemlerinden gizlenme davranışlarını kapsar.",
	"inhibit-response-function":
		"Endüstriyel koruma ve müdahale mekanizmalarının engellenmesini inceler.",
	"impair-process-control": "Fiziksel süreç kontrolünün bozulmasını inceler.",
};
const byId = new Map<string, typeof rules>();
for (const r of rules)
	for (const id of r.ids) {
		if (!byId.has(id)) byId.set(id, []);
		byId.get(id)!.push(r);
	}
const mapped = (x: Tech) =>
	Array.from(new Set([x.id, ...x.aliases].flatMap((id) => byId.get(id) || [])));
const key = (s: string) =>
	s.toLowerCase().replaceAll("ı", "i").replaceAll("i̇", "i");
let matrix = matrices[0],
	current = "T1059.001",
	vendor = 0,
	limit = 50,
	filtered: Tech[] = [],
	custom: [string[], string[]] | undefined,
	raw = "",
	example = false,
	version = 0;
const search = new Map<string, string>();
for (const m of matrices)
	for (const x of m.techniques)
		search.set(
			m.domain + x.id,
			key(
				[
					x.id,
					...x.aliases,
					x.name,
					...x.platforms,
					...x.analytics.flatMap((a) => [a.id, ...a.logs]),
					...mapped(x).map((r) => r.title + " " + r.source),
				].join(" "),
			),
		);
write(
	"stats",
	matrices.reduce((n, m) => n + m.techniques.length, 0) +
		t(" teknik ve alt teknik", " techniques and sub-techniques") +
		" · " +
		rules.length +
		" SigmaHQ · " +
		platforms.length +
		" " +
		t("ürün", "products"),
);
el("pause").onclick = () => {
	const radar = document.querySelector<SVGGElement>(".sweep")!;
	const paused = radar.style.animationPlayState === "paused";
	radar.style.animationPlayState = paused ? "running" : "paused";
	write("pause", paused ? "Ⅱ" : "▶");
};
function reset() {
	version++;
	raw = "";
	example = false;
	input("matches").value = "";
	write(
		"result",
		t("Ölçüm için ham eşleşmeleri yükle.", "Load raw matches to measure."),
	);
	write("bars", "");
}
const params = () => ({
	minutes: Number(input("minutes").value),
	threshold: Number(input("threshold").value),
});
function measure() {
	const { minutes, threshold } = params();
	write(
		"policy",
		t("Kural taslağı · Her ", "Rule draft · Every ") +
			minutes +
			t(" dk sonunda cihaz başına en az ", " min, require at least ") +
			threshold +
			t(
				" olay. Aynı pencerede tekrarları birleştir.",
				" hits per device. Merge duplicates within the same bucket.",
			),
	);
	write("bars", "");
	if (!raw) return;
	try {
		const r = replay(raw, minutes, threshold);
		write(
			"result",
			(example
				? t("SENTETİK", "SYNTHETIC")
				: t("YÜKLENEN VERİ", "UPLOADED DATA")) +
				" · " +
				r.events +
				t(" olay · ", " hits · ") +
				r.alerts +
				t(" alarm adayı · ", " alert candidates · ") +
				r.invalid +
				t(" atlanan satır", " skipped rows"),
		);
		for (const x of r.buckets.slice(0, 30)) {
			const b = card(
				"bars",
				(x.hits >= threshold ? "◆ " : "· ") +
					x.host +
					" · " +
					x.utc +
					" × " +
					x.hits,
			);
			b.style.setProperty("--w", (100 * x.hits) / r.buckets[0].hits + "%");
		}
	} catch {
		write(
			"result",
			t(
				"Biçimi ve eşiği kontrol et. En fazla 50.000 olay.",
				"Check format and threshold. Maximum 50,000 events.",
			),
		);
	}
}
for (const k of ["threshold", "minutes"])
	el(k).oninput = () => {
		measure();
		code();
	};
el("demo").onclick = () => {
	reset();
	example = true;
	raw =
		"host,time\nA,2026-12-01T10:01:00Z\nA,2026-12-01T10:07:00Z\nB,2026-12-01T10:04:00Z\nA,2026-12-01T10:17:00Z";
	measure();
};
el("clear").onclick = reset;
addEventListener("pagehide", reset);
input("matches").onchange = async () => {
	const f = input("matches").files?.[0];
	reset();
	const n = version;
	if (!f || f.size > 5000000) {
		write("result", "≤ 5 MB");
		return;
	}
	const text = await f.text();
	if (version === n) {
		raw = text;
		measure();
	}
};
function code() {
	const kind = select("kind").selectedIndex;
	write(
		"exception",
		vendor === 1 && kind === 2
			? t(
					"AQL dakika başına ön sayım üretir. Eşiği QRadar CRE üzerinde aynı kaynak IP için ayarla.",
					"AQL returns per-minute counts. Configure the threshold by source IP in CRE.",
				)
			: "",
	);
	try {
		write(
			"code",
			kind === 2
				? alarm(current, vendor, params().minutes, params().threshold, custom)
				: query(current, vendor, kind === 1, custom),
		);
	} catch {
		write("code", t("Eşik 1–50000 olmalı", "Threshold must be 1–50000"));
	}
	write("copy", t("Kopyala", "Copy"));
}
select("kind").onchange = code;
el("copy").onclick = async () => {
	try {
		await navigator.clipboard.writeText(el("code").textContent || "");
		write("copy", "✓");
	} catch {
		write("copy", t("Elle kopyala", "Copy manually"));
	}
};
el("download").onclick = () => {
	if (!input("threshold").reportValidity() || !params().threshold) return;
	const a = document.createElement("a");
	a.download = current + "-" + vendor + ".json";
	a.href = URL.createObjectURL(
		new Blob(
			[
				JSON.stringify(
					{
						technique: current,
						platform: platforms[vendor],
						draft: true,
						search: query(current, vendor, false, custom),
						count: query(current, vendor, true, custom),
						correlation: alarm(
							current,
							vendor,
							params().minutes,
							params().threshold,
							custom,
						),
						...params(),
						requirements: el("assume").textContent,
						tuning: el("tune").textContent,
					},
					null,
					2,
				),
			],
			{ type: "application/json" },
		),
	);
	a.click();
	setTimeout(() => URL.revokeObjectURL(a.href), 2000);
};
function studio() {
	reset();
	write("vendors", "");
	platforms.forEach(
		(p, i) =>
			void button(
				"vendors",
				p,
				() => {
					vendor = i;
					studio();
				},
				vendor === i,
			),
	);
	const tech = matrix.techniques.find((x) => x.id === current)!;
	const health = telemetry(
		tech.analytics.flatMap((a) => a.logs),
		vendor,
	);
	el("health").hidden = !health;
	write("telemetry", health);
	write(
		"healthnote",
		t(
			"Yalnızca veri hacmi. Alarm ya da teknik tespiti değildir. ",
			"Telemetry volume only. These are not detections. ",
		) +
			(vendor === 1
				? t(
						"1 saat · EventID= biçimli ham kayıtlar için yaklaşık sayım.",
						"One hour · approximate count for EventID= payloads.",
					)
				: vendor >= 3
					? t(
							"24 saat seç. EDR olay aileleri Sysmon ile birebir eşleşmez.",
							"Select 24 hours. EDR families are approximate Sysmon counterparts.",
						)
					: t(
							"24 saat · tablo ve kaynak adlarını ortamına uyarla.",
							"24 hours · adapt table and source names.",
						)),
	);
	const profile = profiles[current];
	el("builder").hidden = !profile && !custom;
	el("custom").hidden = !!profile;
	write(
		"coverage",
		profile
			? profile[0] +
					t(
						" · Windows süreç sinyali. Tekniğin yalnızca bir göstergesini kapsar.",
						" · Windows process signal. Covers one indicator of the technique.",
					)
			: custom
				? t(
						"Kullanıcı koşulu · eşleme doğrulanmadı",
						"User condition · unverified mapping",
					)
				: t(
						"Bu teknik için hazır ürün sorgusu yok. Yukarıdaki kaynakları incele.",
						"No native preset for this technique. Review the sources above.",
					),
	);
	if (!profile && !custom) return;
	const needs = [
		"Sysmon 1 · index=windows · Image / CommandLine / host",
		"AQL · 4688 / Sysmon · UTF8(payload) · sourceip",
		"SecurityEvent 4688 · NewProcessName / CommandLine",
		"Falcon Advanced Event Search · ProcessRollup2",
		"Advanced Hunting · DeviceProcessEvents",
		"XQL · xdr_data / PROCESS_START",
	];
	write(
		"assume",
		needs[vendor] +
			t(
				" · 24 saat. Alan eşlemesini doğrula.",
				" · 24 hours. Verify field mappings.",
			) +
			(vendor >= 3 && vendor !== 4
				? t(
						" Zaman seçicisini son 24 saate ayarla.",
						" Set time picker to last 24h.",
					)
				: "") +
			(vendor === 1
				? t(
						" Ham metin taraması yaklaşık eşleşir. IP cihaz yerine kullanılır. Önce küçük bir aralıkta dene.",
						" Approximate payload match. IP substitutes for host. Test a narrow range first.",
					)
				: ""),
	);
	write(
		"tune",
		t("Yanlış pozitif incelemesi · ", "False positive review · ") +
			(profile?.[tr ? 3 : 4] || t("Onaylı otomasyon", "Approved automation")) +
			t(
				". Üst süreç, hesap ve cihaz rolüyle doğrula. İstisnaları tek bir onaylı iş akışıyla sınırla.",
				". Check parent, account and device role. Scope exceptions to a verified workflow.",
			),
	);
	write(
		"hint",
		t("Beklenen sütunlar · ", "Expected columns · ") +
			[
				"host / _time",
				"sourceip / starttime",
				"Computer / TimeGenerated",
				"ComputerName / @timestamp",
				"DeviceName / Timestamp",
				"agent_hostname / _time",
			][vendor] +
			t(
				". Zaman ISO 8601 (saat dilimli) veya Unix saniye/ms. İlk 30 pencere gösterilir.",
				". ISO 8601 with time zone or Unix seconds/ms. Top 30 buckets shown.",
			),
	);
	code();
	measure();
}
el("apply").onclick = () => {
	const a = input("image").value.trim(),
		b = input("token").value.trim();
	if (
		!/^[a-z0-9.-]{1,60}\.exe$/i.test(a) ||
		!/^[-a-z0-9 .:/]{2,80}$/i.test(b)
	) {
		write(
			"warning",
			t(
				"Geçerli .exe adı ve sade bir ifade gir.",
				"Use an .exe name and a plain term.",
			),
		);
		return;
	}
	custom = [[a], [b]];
	write("warning", "");
	studio();
};
function show(x: Tech) {
	current = x.id;
	custom = undefined;
	write("warning", "");
	input("image").value = "";
	input("token").value = "";
	write(
		"tid",
		x.id +
			" / " +
			matrix.domain.toUpperCase() +
			" " +
			matrix.version +
			(x.aliases.length ? " · " + x.aliases.join(", ") : ""),
	);
	write("name", x.name);
	write("summary", x.summary);
	write("tags", "");
	for (const v of [...x.phases, ...x.platforms]) {
		const s = document.createElement("span");
		s.textContent = v;
		el("tags").append(s);
	}
	write("source", "");
	link(
		"source",
		"MITRE ATT&CK®",
		"https://attack.mitre.org/techniques/" + x.id.replace(".", "/") + "/",
	);
	write("analytics", "");
	for (const a of x.analytics)
		card("analytics", a.id + " · " + a.summary + "\n" + a.logs.join(" / "));
	const matches = mapped(x);
	const q = key(input("find").value);
	matches.sort(
		(a, b) =>
			Number(key(b.title).includes(q)) - Number(key(a.title).includes(q)),
	);
	write(
		"rulecount",
		"SigmaHQ · " + matches.length + t(" kaynak kural", " source rules"),
	);
	write("rules", "");
	for (const r of matches) {
		const d = card(
			"rules",
			[r.level, r.status, r.source, r.author].filter(Boolean).join(" · "),
		);
		const a = document.createElement("a");
		a.href =
			"https://github.com/SigmaHQ/sigma/blob/" + revision + "/rules/" + r.path;
		a.textContent = r.title + " ↗";
		a.target = "_blank";
		a.rel = "noopener noreferrer";
		d.prepend(a, document.createElement("br"));
const studio=document.createElement('a');studio.href='../workspace/#rule-'+encodeURIComponent(r.path);studio.textContent=' · Sigma Studio →';d.append(studio)
	}
	if (!matches.length)
		write("rules", t("Doğrudan eşleşme yok.", "No direct matches."));
	studio();
}
function list() {
	write("list", "");
	for (const x of filtered.slice(0, limit))
		button(
			"list",
			x.id + " · " + x.name + (profiles[x.id] ? " ◆" : ""),
			() => {
				show(x);
				for (const b of el("list").querySelectorAll("button"))
					b.setAttribute(
						"aria-pressed",
						String(b.textContent?.startsWith(x.id + " ·")),
					);
				if (innerWidth < 831) el("detail").scrollIntoView();
			},
			x.id === current,
		);
	el("more").hidden = limit >= filtered.length;
}
function refresh() {
	const phase = matrix.tactics.find((a) => a.key === select("phase").value);
	const q = key(input("find").value.trim()),
		scope = select("scope").selectedIndex;
	write(
		"tactic",
		phase
			? phase.id + " · " + (tr ? translations[phase.key] : phase.summary)
			: t(
					"◆ Altı ürün için taslak sorgu var. Kaynak açıklamaları İngilizcedir.",
					"◆ Draft queries for all six products.",
				),
	);
	filtered = matrix.techniques.filter(
		(x) =>
			(!phase || x.phases.includes(phase.key)) &&
			(!scope || (scope === 1 ? mapped(x).length : profiles[x.id])) &&
			search.get(matrix.domain + x.id)?.includes(q),
	);
	const x =
		filtered.find(
			(a) =>
				a.id.toLowerCase() === q ||
				a.aliases.some((k) => k.toLowerCase() === q),
		) ||
		filtered.find((a) => a.id === current) ||
		filtered[0];
	limit = Math.max(50, filtered.indexOf(x) + 1);
	el("list").parentElement!.scrollTop = 0;
	write("count", filtered.length + t(" teknik", " techniques"));
	el("detail").hidden = !x;
	if (x) show(x);
	else reset();
	list();
}
function init() {
	matrix = matrices[select("matrix").selectedIndex];
	const phase = select("phase");
	phase.replaceChildren(new Option(t("Tüm taktikler", "All tactics"), ""));
	for (const a of matrix.tactics)
		phase.add(new Option(a.id + " " + a.name, a.key));
	input("find").value = "";
	select("scope").selectedIndex = 0;
	refresh();
}
el("more").onclick = () => {
	limit += 50;
	list();
};
select("matrix").onchange = init;
select("phase").onchange = select("scope").onchange = refresh;
input("find").oninput = refresh;
init();
