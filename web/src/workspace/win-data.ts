export type Row = Record<string, string>;
export type Item = {
	r: Row;
	n: number;
	ch: string;
	points: number;
	why: string[];
	ids: string[];
	hits: number[];
	parent: number;
	related: number[];
};
export function catalog(tr: boolean) {
	const map = new Map<string, string>();
	for (const line of [
		"Security|4624|Başarılı oturum. Türü ve önceki hataları incele.|Successful logon. Inspect type and previous failures.",
		"Security|4625|Oturum reddedildi. Status, SubStatus ve IP’yi karşılaştır.|Logon denied. Compare status, substatus and IP.",
		"Security|4634|Oturum kapandı. LogonId ile başlangıcı bul.|Logoff. Find start by LogonId.",
		"Security|4648|Açık kimlik bilgisi kullanımı. Hedefi doğrula.|Explicit credentials. Verify destination.",
		"Security|4672|Ayrıcalıklı oturum. LogonId ile 4624 kaydına dön.|Privileged session. Join to 4624 by LogonId.",
		"Security|4688|Yeni süreç. Üst süreci ve komut satırını doğrula.|New process. Review parent and command line.",
		"Security|4697|Servis kuruldu. Dosyanın imzasını doğrula.|Service installed. Check binary signature.",
		"Security|4698|Görev oluşturuldu. TaskContent içindeki eylemi oku.|Task created. Review action in TaskContent.",
		"Security|4699|Görev silindi. Önceki tanımı ara.|Task removed. Find previous definition.",
		"Security|4702|Görev güncellendi. Önceki eylemle karşılaştır.|Task updated. Compare previous action.",
		"Security|4720|Hesap oluşturuldu. Talebi doğrula.|Account created. Verify request.",
		"Security|4728|Global gruba üye eklendi. Üyeyi kontrol et.|Global group member added. Verify member.",
		"Security|4732|Yerel gruba üye eklendi. Grup SID’sini kontrol et.|Local group member added. Review group SID.",
		"Security|4740|Hesap kilitlendi. Çağıran cihazı bul.|Account locked. Find calling host.",
		"Security|4768|Kerberos TGT talebi. Durum ve istemciyi incele.|Kerberos TGT request. Check status and client.",
		"Security|4769|Kerberos servis bileti talebi. SPN ve şifreleme tipini incele.|Kerberos service ticket request. Review SPN and encryption.",
		"Security|4771|Kerberos ön doğrulama hatası. Hata koduna bak.|Kerberos pre-auth failure. Check failure code.",
		"Security|4776|NTLM doğrulaması. Workstation ve Status alanlarına bak.|NTLM validation. Inspect workstation and status.",
		"Security|1102|Denetim günlüğü temizlendi. İşlemi yapan hesabı doğrula.|Audit log cleared. Verify actor.",
		"System|7045|Servis kuruldu. Yol ve çalıştıran hesabı kontrol et.|Service installed. Review path and account.",
		"System|7040|Servis başlatma tipi değişti. Değişiklik kaydını bul.|Service start type changed. Verify change ticket.",
		"System|7036|Servis durumu değişti. Bakım penceresini kontrol et.|Service state changed. Check maintenance window.",
		"PowerShell|4103|Modül kaydı. Payload alanını incele.|Module logging. Inspect payload.",
		"PowerShell|4104|Betik bloğu. ScriptBlockId ve parça sayısını doğrula.|Script block. Verify ScriptBlockId and fragment count.",
		"Sysmon|1|Süreç başladı. ParentProcessGuid ile zinciri izle.|Process started. Follow ParentProcessGuid.",
		"Sysmon|3|Ağ bağlantısı. Hedef IP ve süreci karşılaştır.|Network connection. Compare destination IP and process.",
		"Sysmon|7|Modül yüklendi. İmza ve yolu kontrol et.|Module loaded. Check signature and path.",
		"Sysmon|11|Dosya oluşturuldu. Yazan süreci bul.|File created. Identify writing process.",
		"Sysmon|13|Registry değeri değişti. Önceki değerle karşılaştır.|Registry value changed. Compare previous value.",
		"Sysmon|22|DNS sorgusu. Alan adını süreç ile ilişkilendir.|DNS query. Correlate domain with process.",
	]) {
		const [c, id, a, b] = line.split("|");
		map.set(c + " " + id, tr ? a : b);
	}
	return map;
}
export function cases(tr: boolean) {
	const t = (a: string, b: string) => (tr ? a : b);
	const ip = {
		IpAddress: "203.0.113.42",
		LogonType: "10",
		TargetUserName: "ada",
	};
	const ps = {
		Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
		ProcessGuid: "{LAB-2}",
		ProcessId: "504",
	};
	const packs: [string, string, (string | number | Row)[][]][] = [
		[
			"01   /   RDP",
			t(
				"Üç reddin ardından aynı cihaz, hesap ve IP ile 10 dakika içinde başarı var. 4624 kaydında önceki satırları aç. VPN ve kullanıcının beyanıyla doğrula.",
				"Three failures precede success on the same host, account and IP within ten minutes. Open 4624 and verify VPN history with the user.",
			),
			[
				...[1, 2, 3].map(() => [
					"Security",
					4625,
					{ ...ip, Status: "0xC000006D" },
				]),
				["Security", 4624, { ...ip, TargetLogonId: "0x501" }],
				["Security", 4672, { SubjectLogonId: "0x501", SubjectUserName: "ada" }],
			],
		],
		[
			"02   /   PowerShell",
			t(
				"Word altından PowerShell başlıyor. Ağaçta üst süreci bul. 4104 parçaları zararsız eğitim metnidir. DNS ve ağ olaylarını ProcessGuid ile doğrula.",
				"Word starts PowerShell. Trace the parent. The 4104 fragments contain benign training text. Verify DNS and network activity by ProcessGuid.",
			),
			[
				[
					"Sysmon",
					1,
					{
						Image: "C:\\Office\\WINWORD.EXE",
						ProcessGuid: "{LAB-1}",
						ProcessId: "460",
					},
				],
				[
					"Sysmon",
					1,
					{
						...ps,
						ParentImage: "C:\\Office\\WINWORD.EXE",
						ParentProcessGuid: "{LAB-1}",
						CommandLine: "powershell.exe -File inventory.ps1",
					},
				],
				...[1, 2].map((i) => [
					"PowerShell",
					4104,
					{
						ScriptBlockId: "lab",
						MessageNumber: String(i),
						MessageTotal: "2",
						ScriptBlockText: i === 1 ? "Get-" : "Date",
					},
				]),
				["Sysmon", 22, { ...ps, QueryName: "inventory.example.org" }],
				[
					"Sysmon",
					3,
					{ ...ps, DestinationIp: "192.0.2.55", DestinationPort: "443" },
				],
			],
		],
		[
			"03   /   Kerberos · NTLM",
			t(
				"4771 hatasından sonra TGT ve servis bileti taleplerini incele. NTLM kaydı başka cihazdan geliyor. Aynı hesap tek başına aynı oturumu kanıtlamaz.",
				"Inspect tickets after a 4771 failure. NTLM comes from another workstation. The same account alone does not prove a shared session.",
			),
			[
				["Security", 4771, { ...ip, Status: "0x18" }],
				["Security", 4768, { ...ip, Status: "0x0" }],
				[
					"Security",
					4769,
					{ ...ip, ServiceName: "cifs/LAB", TicketEncryptionType: "0x17" },
				],
				[
					"Security",
					4776,
					{ TargetUserName: "ada", Workstation: "WS-09", Status: "0xC000006A" },
				],
			],
		],
		[
			"04   /   Service · Task",
			t(
				"7045 ve 4698 aynı dosyayı işaret ediyor. 4702 ile görev değişmiş. Bakım kaydı ve dosya imzasını kontrol et. 1102 için ayrıca yetki doğrula.",
				"7045 and 4698 reference the same file. 4702 changes the task. Check maintenance records, file signature and authority for 1102.",
			),
			[
				[
					"System",
					7045,
					{ ServiceName: "LabSync", ImagePath: "C:\\Lab\\sync.exe" },
				],
				[
					"Security",
					4698,
					{
						TaskName: "LabSync",
						TaskContent: "<Command>C:\\Lab\\sync.exe</Command>",
					},
				],
				[
					"Security",
					4702,
					{
						TaskName: "LabSync",
						TaskContent: "<Command>C:\\Lab\\sync-v2.exe</Command>",
					},
				],
				[
					"Security",
					1102,
					{
						SubjectUserName: "lab-admin",
						Provider: "Microsoft-Windows-Eventlog",
					},
				],
			],
		],
	];
	return packs.map(([name, note, rows]) => ({
		name,
		note,
		rows: rows.map(([Channel, EventID, data], i) => ({
			Channel,
			EventID,
			Computer: "LAB-01",
			_time: new Date(Date.UTC(2026, 0, 11, 12, i)).toISOString(),
			...(data as Row),
		})),
	}));
}
