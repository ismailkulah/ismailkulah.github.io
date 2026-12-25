import { stringify } from "yaml";
export function lessons(tr: boolean) {
	const t = (a: string, b: string) => (tr ? a : b);
	const cases = [
		{
			name: "Office → PowerShell",
			id: "T1059.001",
			category: "process_creation",
			sel: {
				"ParentImage|endswith": ["winword.exe", "excel.exe"],
				"Image|endswith": "powershell.exe",
			},
			yes: { ParentImage: "WINWORD.EXE", Image: "powershell.exe" },
			no: { ParentImage: "explorer.exe", Image: "powershell.exe" },
			note: t(
				"Office alt sürecini incele. İkinci kayıtta aynı davranış onaylı bir makroya ait. Dördüncü olay etikete göre zararlı ama üst süreç koşulunu karşılamıyor.",
				"Review Office child processes. Row two is an approved macro. Row four is labelled malicious but misses the parent condition.",
			),
		},
		{
			name: "DNS · TXT",
			id: "T1071.004",
			category: "dns_query",
			sel: {
				"QueryName|endswith": ".example.org",
				"QueryName|contains": "sync",
			},
			yes: {
				QueryName: "sync.example.org",
				DestinationIp: "192.0.2.53",
				QueryType: "TXT",
			},
			no: { QueryName: "updates.example.org", DestinationIp: "192.0.2.53" },
			note: t(
				"Sentetik alan adı kuralıdır. İkinci sorgu yedekleme istemcisinden geliyor. DNS kaydı tek başına saldırı kanıtı sayılmaz.",
				"Synthetic domain rule. The second request is a backup client. A DNS lookup alone cannot prove an attack.",
			),
		},
		{
			name: "Network · TLS",
			id: "T1071.001",
			category: "network_connection",
			sel: { DestinationPort: 443, DestinationIp: "203.0.113.8" },
			yes: { DestinationPort: 443, DestinationIp: "203.0.113.8" },
			no: { DestinationPort: 443, DestinationIp: "198.51.100.2" },
			note: t(
				"Eğitim IP’sini ve 443 portunu karşılaştır. İkinci olay yetkili izleme trafiğidir. Port bilgisi protokolü kanıtlamaz.",
				"Compare the lab address and port 443. The second row is approved monitoring traffic. Port alone cannot prove protocol.",
			),
		},
		{
			name: "Windows · 4625",
			id: "T1110",
			category: "security",
			sel: { EventID: 4625, LogonType: 3 },
			yes: { EventID: 4625, LogonType: 3, SourceIp: "192.0.2.12" },
			no: { EventID: 4625, LogonType: 2 },
			note: t(
				"Ağ oturumu hatalarını cihaz bazında grupla. İkinci kayıt eski parola kullanan servis hesabıdır. Eşiği üçe çıkarıp alarm farkını incele.",
				"Group network logon failures by device. The second row is a stale service password. Raise the threshold to three and compare.",
			),
		},
	];
	return cases.map((c) => {
		const events = [c.yes, c.yes, c.no, c.no, c.yes].map((row, i) => ({
			...row,
			_time: new Date(Date.UTC(2026, 0, 12, 9, i)).toISOString(),
			Computer: "LAB-02",
			User: i === 1 ? "svc-lab" : "ada",
			_label: [0, 3, 4].includes(i) ? "malicious" : "benign",
		}));
		return {
			...c,
			events,
			yaml: stringify({
				title: c.name,
				description: c.note,
				author: "IK Lab",
				status: "experimental",
				level: "medium",
				tags: ["attack." + c.id.toLowerCase()],
				logsource: {
					product: "windows",
					...(c.category === "security"
						? { service: "security" }
						: { category: c.category }),
				},
				detection: { selection: c.sel, condition: "selection" },
				falsepositives: ["Approved lab automation"],
			}),
		};
	});
}
