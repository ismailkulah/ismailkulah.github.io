export const forensic = [
	[
		"pcap",
		"DFIR",
		"PCAP paket inceleme",
		"PCAP packet inspection",
		"Klasik PCAP · Ethernet IPv4, TCP/UDP, VLAN · PCAPNG desteklenmez",
		"Classic PCAP · Ethernet IPv4, TCP/UDP, VLAN · no PCAPNG",
	],
	[
		"mft",
		"DFIR",
		"NTFS MFT zaman analizi",
		"NTFS MFT timestamps",
		"Ham 1024 baytlık FILE kayıtları · 512 bayt sektör · $SI ve $FN",
		"Raw 1024-byte FILE records · 512-byte sectors · $SI and $FN",
	],
	[
		"pe",
		"DFIR",
		"PE bölüm analizi",
		"PE section analysis",
		"PE32 / PE32+ · izinler, entropi, giriş RVA ve COFF zamanı",
		"PE32 / PE32+ · permissions, entropy, entry RVA and COFF time",
	],
	[
		"strings",
		"DFIR",
		"İkili dosya dizgeleri",
		"Binary strings",
		"ASCII ve UTF-16LE içindeki 6+ yazdırılabilir ASCII karakteri ve dosya konumu",
		"Locate runs of 6+ printable ASCII characters in ASCII and UTF-16LE",
	],
] as const;
export const soc = [
	...forensic,
	[
		"ioc",
		"IOC",
		"Gösterge ayıklama",
		"Indicator extraction",
		"IPv4, URL, e-posta, alan adı ve özetleri say",
		"Count IPv4, URL, email, domain and hash candidates",
	],
	[
		"match",
		"IOC",
		"İzleme listesi eşleştirme",
		"Watchlist matching",
		"İlk satıra virgülle göstergeleri, altına günlükleri gir",
		"Comma-separated indicators on line one, logs below",
	],

	[
		"web-log",
		"LOG",
		"Web erişim özeti",
		"Web access report",
		"Apache Common ve Combined günlüklerinde durum, yol ve istemci",
		"Status, paths and clients in Apache Common and Combined logs",
	],
	[
		"ssh-log",
		"LOG",
		"SSH oturum incelemesi",
		"SSH session review",
		"OpenSSH Accepted ve Failed kayıtlarını kullanıcı ve IP ile eşleştir",
		"Group OpenSSH Accepted and Failed entries by account and IP",
	],
	[
		"syslog",
		"LOG",
		"Syslog ayrıştırıcı",
		"Syslog parser",
		"Klasik ay gün saat sunucu süreç[pid] biçimini sütunlara ayır",
		"Split classic month day time host process[pid] records into columns",
	],
	[
		"fields",
		"LOG",
		"JSON alan profili",
		"JSON field profiler",
		"JSONL veya JSON dizisinde eksik alanlar, türler ve benzersiz değerler",
		"Missing keys, types and distinct values in JSONL or JSON arrays",
	],
	[
		"timeline",
		"IR",
		"Olay zaman çizelgesi",
		"Incident timeline",
		"Saat dilimli ISO tarih içeren satırları UTC sırasına koy",
		"Order lines containing ISO timestamps with offsets in UTC",
	],

	[
		"auth",
		"SOC",
		"Oturum korelasyonu",
		"Login correlation",
		"JSONL içinde aynı kullanıcı ve IP için 10 dakikada 3 hata sonrası başarı",
		"JSONL · success after 3 failures in 10 minutes for the same account and IP",
	],
	[
		"alerts",
		"SOC",
		"Alarm birleştirme",
		"Alert grouping",
		"JSONL içinde kural ve cihaz bazında tekrarlar, ilk ve son görülme",
		"JSONL · count alerts by rule and host with first and last seen",
	],
	[
		"windows",
		"SOC",
		"Windows olay özeti",
		"Windows event summary",
		"Security JSONL dışa aktarımında olay, cihaz ve hedef hesap",
		"Summarize event IDs, hosts and targets in Windows Security JSONL",
	],
	[
		"process",
		"SOC",
		"Süreç ilişkileri",
		"Process relationships",
		"JSONL anlık görüntüsünde PID, üst süreç, eksik ebeveyn ve döngüler",
		"Inspect PID parents, missing parents and loops in a JSONL snapshot",
	],
	[
		"dns-log",
		"NET",
		"DNS hata dağılımı",
		"DNS failure distribution",
		"JSONL içinde istemci başına NXDOMAIN oranı ve benzersiz sorgular",
		"JSONL · NXDOMAIN ratio and distinct queries by client",
	],
	[
		"traffic",
		"NET",
		"Veri çıkış özeti",
		"Outbound volume",
		"JSONL akışlarında kaynak ve hedefe göre gönderilen baytlar",
		"Aggregate sent bytes by source and destination in JSONL flows",
	],
	[
		"ip-scope",
		"NET",
		"IPv4 kapsamı",
		"IPv4 scope",
		"Günlüklerde özel, yerel, test ve diğer IPv4 adreslerini ayır",
		"Classify private, local, documentation and other IPv4 addresses",
	],
	[
		"headers",
		"NET",
		"HTTP başlık kontrolü",
		"HTTP header review",
		"Yapıştırılan yanıtın güvenlik başlıklarını ve tekrarları incele",
		"Review security headers and duplicates in a pasted response",
	],
] as const;
export const samples: Record<string, string> = {
	ioc: "user@example.org hxxps://example[.]org/test 192.0.2.3 192.0.2.3",
	match:
		"192.0.2.3,example.org\nsrc=192.0.2.30\nsrc=192.0.2.3 host=example.org",
	"web-log":
		'192.0.2.3 - - [17/Dec/2026:10:11:12 +0000] "GET /login HTTP/1.1" 403 40',
	"ssh-log":
		"sshd[10]: Failed password for invalid user demo from 192.0.2.3 port 2222 ssh2\nsshd[11]: Accepted publickey for demo from 192.0.2.3 port 2222 ssh2",
	syslog: "Dec 17 12:15:30 host01 audit[451]: session closed",
	fields: '{"host":"ws1","pid":21}\n{"host":"ws2","user":"demo"}',
	timeline:
		"2026-12-17T11:00:00Z review\n2026-12-17T12:00:00+03:00 alert\n2026-12-17T09:00:20Z assigned",
	auth: [0, 1, 2, 3]
		.map((n) =>
			JSON.stringify({
				time: "2026-12-17T09:0" + n + ":00Z",
				user: "demo",
				ip: "192.0.2.3",
				result: n === 3 ? "success" : "failure",
			}),
		)
		.join("\n"),
	alerts:
		'{"time":"2026-12-17T10:00:00Z","rule":"New login","host":"ws1"}\n{"time":"2026-12-17T10:02:00Z","rule":"New login","host":"ws1"}',
	windows: '{"EventID":4625,"Computer":"ws1","TargetUserName":"demo"}',
	process:
		'{"pid":1,"ppid":0,"name":"init"}\n{"pid":42,"ppid":1,"name":"service"}',
	"dns-log":
		'{"client":"192.0.2.3","query":"demo.invalid","rcode":"NXDOMAIN"}\n{"client":"192.0.2.3","query":"example.org","rcode":"NOERROR"}',
	traffic: '{"src":"192.0.2.3","dst":"198.51.100.2","bytes":4096}',
	"ip-scope": "10.1.2.3 127.0.0.1 192.0.2.12",
	headers:
		"HTTP/2 200\nContent-Security-Policy: default-src 'self'\nX-Content-Type-Options: nosniff",
};
