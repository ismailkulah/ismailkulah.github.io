import { catalog } from "./tools";
export const hubs = [
	[
		"Analyze",
		"E-posta, dosya ve olay incelemesi",
		"Mail, files and incident triage",
		"phishing malware investigation alerts web-log ssh-log headers",
	],
	[
		"Intelligence",
		"IOC zenginleştirme ve zafiyet araştırması",
		"IOC enrichment and vulnerability research",
		"intel vic match cross-ioc ip-scope",
	],
	[
		"Detection",
		"Kural haritası, test ve tehdit avı",
		"Rule map, replay and hunting",
		"detection detection2 hunt",
	],
	[
		"Forensics",
		"Disk, sistem izleri, Windows ve ağ kayıtları",
		"Disk, system artifacts and network evidence",
		"forensic winlog networklab superline manifest prefetch amcache shimcache registry lnk jumplist shellbags recycle mft",
	],
	[
		"Utilities",
		"Dönüştürme, doğrulama ve maskeleme",
		"Transform, verify and redact",
		"time hash json base64 hex url defang redact unicode privacy password vault",
	],
] as const;
export const desks = [
	[
		"malware",
		"Malware Lab",
		"Dosya türü, imza, PE ve dizgeler",
		"File format, signatures, PE and strings",
	],
	[
		"investigation",
		"SOC Investigation",
		"Bulguları tek vakada ilişkilendir",
		"Link findings in one case",
	],
	[
		"intel",
		"Threat Intelligence",
		"IOC ayıkla, doğrula ve zenginleştir",
		"Extract, verify and enrich indicators",
	],
	[
		"vic",
		"Vulnerability Intelligence",
		"CVE arşivi, KEV ve EPSS",
		"CVE archive, KEV and EPSS",
	],
	[
		"detection2",
		"Detection Engineering",
		"Sigma kuralı yaz, karşılaştır ve olaylarla dene",
		"Write, compare and replay Sigma rules",
	],
	[
		"hunt",
		"Threat Hunting",
		"Olaylar arasında davranış zincirlerini bul",
		"Hunt behavioral chains across events",
	],
	[
		"forensic",
		"Forensic Lab",
		"Artefakt, YARA ve vaka raporları",
		"Artifacts, YARA and case reports",
	],
	[
		"winlog",
		"Windows & AD",
		"EVTX, Sysmon, Kerberos ve kimlik korelasyonu",
		"EVTX, Sysmon, Kerberos and identity correlation",
	],
	[
		"networklab",
		"Network Forensics",
		"PCAP, PCAPNG, DNS, HTTP ve TLS incelemesi",
		"PCAP, PCAPNG, DNS, HTTP and TLS analysis",
	],
	["vault", "Vault", "Yerel şifreli vaka kasası", "Local encrypted case vault"],
];
export function toolsFor(en: boolean) {
	return hubs.flatMap(([group, , , ids]) =>
		ids.split(" ").map((id) => {
			const d = desks.find((x) => x[0] === id),
				a = catalog.find((x) => x[0] === id);
			if (!a && !d) throw Error(id);
			return {
				id,
				group,
				title:
					id === "detection" ? "ATT&CK Rule Map" : d ? d[1] : a![en ? 3 : 2],
				note: d ? d[en ? 3 : 2] : a![en ? 5 : 4],
				path: d ? "workspace/#" + id : id + "/",
			};
		}),
	);
}
