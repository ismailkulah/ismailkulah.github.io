import { parse } from "csv-parse/browser/esm/sync";
export const platforms = [
	"Splunk",
	"QRadar",
	"Sentinel",
	"CrowdStrike Falcon",
	"Defender XDR",
	"Cortex XDR",
];
export const profiles: Record<
	string,
	[string, string[], string[], string, string]
> = {
	"T1059.001": [
		"PowerShell · encoded input",
		["powershell.exe", "pwsh.exe"],
		["-encodedcommand", "-enc "],
		"Orkestrasyon ve yazılım dağıtımı",
		"Orchestration and software deployment",
	],
	"T1059.003": [
		"CMD · shell execution",
		["cmd.exe"],
		[" /c ", " /k "],
		"Oturum açma betikleri",
		"Logon scripts",
	],
	"T1059.005": [
		"VBScript · script host",
		["wscript.exe", "cscript.exe"],
		[".vbs", ".vbe"],
		"Eski yönetim betikleri",
		"Legacy automation",
	],
	"T1059.007": [
		"JavaScript · script host",
		["wscript.exe", "cscript.exe"],
		[".js", ".jse"],
		"Kurulum betikleri",
		"Installer scripts",
	],
	"T1053.005": [
		"Scheduled task registration",
		["schtasks.exe"],
		["/create", "/change"],
		"Zamanlanmış bakım",
		"Scheduled maintenance",
	],
	"T1543.003": [
		"Service configuration",
		["sc.exe"],
		[" create ", " config "],
		"Yazılım kurulumu",
		"Software installation",
	],
	"T1547.001": [
		"Registry startup changes",
		["reg.exe"],
		["currentversion"],
		"Oturum açma uygulamaları",
		"Login applications",
	],
	T1047: [
		"WMI process activity",
		["wmic.exe"],
		["process call create"],
		"Uç nokta yönetimi",
		"Endpoint management",
	],
	"T1218.011": [
		"DLL invocation",
		["rundll32.exe"],
		[".dll,", ".cpl,"],
		"Denetim Masası ve sürücüler",
		"Control Panel and drivers",
	],
	"T1218.010": [
		"Component registration",
		["regsvr32.exe"],
		[".dll", ".ocx"],
		"Bileşen güncellemeleri",
		"Component updates",
	],
	"T1218.005": [
		"HTML application",
		["mshta.exe"],
		[".hta", "https://", "http://"],
		"Eski kurumsal uygulamalar",
		"Legacy enterprise applications",
	],
	"T1218.007": [
		"Windows Installer",
		["msiexec.exe"],
		["https://", "http://"],
		"Yazılım dağıtımı",
		"Software distribution",
	],
	"T1685.005": [
		"Event log clearing",
		["wevtutil.exe"],
		[" cl ", " clear-log "],
		"Planlı günlük bakımı",
		"Planned log maintenance",
	],
	T1490: [
		"Recovery configuration",
		["vssadmin.exe", "wbadmin.exe"],
		["delete shadows", "delete catalog"],
		"Yedek saklama politikası",
		"Backup retention",
	],
	"T1136.001": [
		"Local account provisioning",
		["net.exe", "net1.exe"],
		["/add"],
		"Hesap yönetimi",
		"Account provisioning",
	],
	"T1069.001": [
		"Local group query",
		["net.exe", "net1.exe"],
		[" localgroup "],
		"Yetki denetimi",
		"Access review",
	],
	"T1087.002": [
		"Domain user query",
		["net.exe", "net1.exe"],
		["/domain"],
		"Dizin yönetimi",
		"Directory administration",
	],
	"T1560.001": [
		"Archive creation",
		["7z.exe", "7za.exe", "rar.exe"],
		[" a ", " u "],
		"Yedekleme ve paketleme",
		"Backup and packaging",
	],
	T1119: [
		"Bulk file copy",
		["robocopy.exe"],
		[" /e", " /mir"],
		"Dosya sunucusu eşitleme",
		"File server sync",
	],
	"T1021.001": [
		"Remote desktop client",
		["mstsc.exe"],
		["/v:", ".rdp"],
		"Uzaktan destek",
		"Remote support",
	],
	T1105: [
		"Network download utility",
		["curl.exe", "wget.exe"],
		["https://", "http://"],
		"Paket indirme",
		"Package downloads",
	],
	T1016: [
		"Network configuration query",
		["ipconfig.exe"],
		["/all"],
		"Ağ sorun giderme",
		"Network troubleshooting",
	],
	T1033: [
		"Identity query",
		["whoami.exe"],
		["/all", "/user", "/groups"],
		"Kimlik sorun giderme",
		"Identity troubleshooting",
	],
};
export const required: Record<string, string> = {
	"T1547.001": "run",
	"T1136.001": " user ",
	"T1087.002": " user ",
};
export function query(
	id: string,
	p: number,
	measure: boolean,
	custom?: [string[], string[]],
) {
	const [, images, terms] = profiles[id] || ["", ...(custom || [[], []])];
	const names = images as string[],
		args = terms as string[];
	if (!names.length || !args.length) throw Error();
	const safe = (s: string) => {
		if (!/^[a-z0-9 ,.:/_-]{1,80}$/i.test(s)) throw Error();
		return s.toLowerCase();
	};
	const fields = [
		["Image", "CommandLine"],
		["UTF8(payload)", "UTF8(payload)"],
		["NewProcessName", "CommandLine"],
		["ImageFileName", "CommandLine"],
		["FileName", "ProcessCommandLine"],
		["action_process_image_name", "action_process_image_command_line"],
	][p];
	const cond = (s: string, image: boolean) => {
		const f = fields[image ? 0 : 1],
			x = safe(s.replaceAll("\\", ""));
		if (p === 0)
			return "like(lower(" + f + '), "%' + x.replaceAll("_", "_") + '%")';
		if (p === 1) return f + " ILIKE '%" + x + "%'";
		if (p === 2 || p === 4)
			return f + " " + (image ? "endswith" : "contains") + ' "' + x + '"';
		if (p === 3) return f + "=/" + x.replace(/[./]/g, "\\$&") + "/i";
		return "lowercase(" + f + ') contains "' + x + '"';
	};
	const or = p === 2 || p === 4 || p === 5 ? " or " : " OR ",
		and = or === " or " ? " and " : " AND ";
	const group = (items: string[], image: boolean) =>
		"(" + items.map((x) => cond(x, image)).join(or) + ")";
	const filter = [
		group(names, true),
		group(args, false),
		...(required[id] ? [cond(required[id], false)] : []),
	].join(and);
	const selects = [
		'index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-24h latest=now\n| where ' +
			filter,
		"SELECT " +
			(measure
				? "sourceip, COUNT(*) AS hits"
				: "starttime, sourceip, username, UTF8(payload) AS event_text") +
			" FROM events\nWHERE (UTF8(payload) ILIKE '%4688%' OR UTF8(payload) ILIKE '%Sysmon%') AND " +
			filter,
		"SecurityEvent\n| where TimeGenerated >= ago(24h) and EventID == 4688\n| where " +
			filter,
		"#event_simpleName=ProcessRollup2\n| " + filter,
		'DeviceProcessEvents\n| where Timestamp >= ago(24h) and ActionType == "ProcessCreated"\n| where ' +
			filter,
		"dataset = xdr_data\n| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START\n| filter " +
			filter,
	];
	const details = [
		"table _time host User Image ParentImage CommandLine ProcessGuid",
		" LAST 24 HOURS",
		"project TimeGenerated, Computer, SubjectUserName, NewProcessName, ParentProcessName, CommandLine",
		"table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, aid], limit=10000)",
		"project Timestamp, DeviceId, DeviceName, ReportId, AccountName, FileName, InitiatingProcessFileName, ProcessCommandLine",
		"fields _time, agent_hostname, actor_process_image_name, action_process_image_name, action_process_image_command_line",
	];
	const counts = [
		"stats count AS hits by host | sort -hits",
		" GROUP BY sourceip ORDER BY hits DESC LAST 24 HOURS",
		"summarize hits=count() by Computer | order by hits desc",
		"groupBy([ComputerName], function=count(as=hits)) | sort(hits, order=desc)",
		"summarize hits=count() by DeviceName | order by hits desc",
		"comp count() as hits by agent_hostname | sort desc hits",
	];
	return selects[p] + (p === 1 ? "" : "\n| ") + (measure ? counts : details)[p];
}
export function replay(input: string, minutes: number, threshold: number) {
	if (input.length > 5000000) throw Error();
	const records: Record<string, unknown>[] = input.trim().startsWith("[")
		? JSON.parse(input)
		: parse(input, { columns: true, bom: true, skip_empty_lines: true });
	if (
		!Array.isArray(records) ||
		!records.length ||
		records.length > 50000 ||
		!Number.isInteger(minutes) ||
		minutes < 1 ||
		!Number.isInteger(threshold) ||
		threshold < 1
	)
		throw Error();
	const groups = new Map<string, number>();
	let invalid = 0;
	for (const r of records) {
		const host = String(
			r.host ??
				r.Computer ??
				r.ComputerName ??
				r.DeviceName ??
				r.agent_hostname ??
				r.sourceip ??
				"",
		)
			.trim()
			.toLowerCase();
		const raw = String(
			r._time ??
				r.starttime ??
				r.TimeGenerated ??
				r.Timestamp ??
				r["@timestamp"] ??
				r.time ??
				"",
		);
		const ms = /^\d{10}(\.\d+)?$/.test(raw)
			? Number(raw) * 1000
			: /^\d{13}$/.test(raw)
				? Number(raw)
				: /(?:Z|[+-]\d\d:?\d\d)$/i.test(raw)
					? Date.parse(raw)
					: NaN;
		if (!host || !Number.isFinite(ms)) {
			invalid++;
			continue;
		}
		const key = JSON.stringify([
			host,
			Math.floor(ms / (minutes * 60000)) * minutes * 60000,
		]);
		groups.set(key, (groups.get(key) || 0) + 1);
	}
	const buckets = [...groups]
		.map(([k, n]) => {
			const [host, ts] = JSON.parse(k);
			return { host, utc: new Date(ts).toISOString(), hits: n };
		})
		.sort((a, b) => b.hits - a.hits);
	return {
		events: records.length - invalid,
		invalid,
		alerts: buckets.filter((x) => x.hits >= threshold).length,
		buckets,
	};
}
export function alarm(
	id: string,
	p: number,
	m: number,
	n: number,
	custom?: [string[], string[]],
) {
	if (
		![5, 15, 30, 60].includes(m) ||
		!Number.isInteger(n) ||
		n < 1 ||
		n > 50000
	)
		throw Error();
	const raw = query(id, p, false, custom);
	if (p === 1) {
		const window = "DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')";
		return (
			"SELECT sourceip, " +
			window +
			" AS minute_key, COUNT(*) AS events_per_minute FROM events" +
			raw
				.split(" FROM events")[1]
				.replace(
					" LAST 24 HOURS",
					" GROUP BY sourceip, " + window + " LAST 24 HOURS",
				)
		);
	}
	const prefix = raw.slice(0, raw.lastIndexOf("\n| "));
	const tails = [
		"| bin _time span=" +
			m +
			"m\n| stats count AS hits values(Image) AS images values(User) AS users by host _time\n| where hits >= " +
			n,
		"",
		"| summarize hits=count(), processes=make_set(NewProcessName, 10), accounts=make_set(SubjectUserName, 10) by Computer, bin(TimeGenerated, " +
			m +
			"m)\n| where hits >= " +
			n,
		"| bucket(span=" +
			m +
			"m, field=ComputerName, function=count(as=hits))\n| hits >= " +
			n,
		"| summarize hits=count(), processes=make_set(FileName, 10), accounts=make_set(AccountName, 10), arg_max(Timestamp, ReportId) by DeviceId, DeviceName, Window=bin(Timestamp, " +
			m +
			"m)\n| where hits >= " +
			n,
		"| bin _time span = " +
			m +
			"m\n| comp count() as hits by agent_hostname, _time\n| filter hits >= " +
			n,
	];
	return prefix + "\n" + tails[p];
}

export function telemetry(logs: string[], vendor: number) {
	const codes = (source: string) => [
		...new Set(
			logs
				.filter((l) => l.startsWith("WinEventLog:" + source + " · EventCode="))
				.flatMap((l) => l.split("EventCode=")[1].match(/\b\d{1,5}\b/g) || []),
		),
	];
	const sys = codes("Sysmon"),
		sec = codes("Security");
	if (!sys.length && !sec.length) return "";
	if (vendor === 0)
		return (
			"index=windows earliest=-24h latest=now (" +
			[
				sys.length
					? '(sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode IN (' +
						sys.join(",") +
						"))"
					: "",
				sec.length
					? '(sourcetype="XmlWinEventLog:Security" EventCode IN (' +
						sec.join(",") +
						"))"
					: "",
			]
				.filter(Boolean)
				.join(" OR ") +
			")\n| stats count AS events dc(host) AS devices latest(_time) AS last_seen by sourcetype EventCode\n| convert ctime(last_seen)"
		);
	if (vendor === 1)
		return (
			"SELECT LOGSOURCENAME(logsourceid) AS source_name, QIDNAME(qid) AS event_name, COUNT(*) AS events_count FROM events WHERE (" +
			[...new Set([...sys, ...sec])]
				.map((n) => "UTF8(payload) ILIKE '%EventID=" + n + "%'")
				.join(" OR ") +
			") GROUP BY logsourceid, qid LAST 1 HOURS"
		);
	if (vendor === 2)
		return (
			[
				sys.length
					? '(WindowsEvent | where TimeGenerated >= ago(24h) and Channel == "Microsoft-Windows-Sysmon/Operational" and EventID in (' +
						sys.join(",") +
						") | project TimeGenerated, Computer, EventID, Channel)"
					: "",
				sec.length
					? "(SecurityEvent | where TimeGenerated >= ago(24h) and EventID in (" +
						sec.join(",") +
						') | project TimeGenerated, Computer, EventID, Channel="Security")'
					: "",
			]
				.filter(Boolean)
				.join("\n| union ") +
			"\n| summarize events=count(), devices=dcount(Computer), lastSeen=max(TimeGenerated) by Channel, EventID"
		);
	const available = new Set(sys);
	if (sec.includes("4688")) available.add("1");
	const types = [
		["1", "ProcessRollup2", "DeviceProcessEvents", "PROCESS"],
		["3", "NetworkConnectIP4", "DeviceNetworkEvents", "NETWORK"],
		["11", "NewExecutableWritten", "DeviceFileEvents", "FILE"],
		["22", "DnsRequest", "DeviceNetworkEvents", "NETWORK"],
		["13", "RegSystemConfigValueUpdate", "DeviceRegistryEvents", "REGISTRY"],
	].filter((row) => available.has(row[0]));
	if (!types.length) return "";
	const names = [...new Set(types.map((row) => row[vendor - 2]))];
	if (vendor === 3)
		return (
			names.map((n) => "#event_simpleName=" + n).join(" OR ") +
			"\n| groupBy([#event_simpleName], function=count(as=events))"
		);
	if (vendor === 4)
		return names
			.map(
				(n) =>
					n +
					' | where Timestamp >= ago(24h) | summarize events=count(), devices=dcount(DeviceId), lastSeen=max(Timestamp) | extend Source="' +
					n +
					'"',
			)
			.map((x) => "(" + x + ")")
			.join("\n| union ");
	return (
		"dataset = xdr_data\n| filter " +
		names.map((n) => "event_type = ENUM." + n).join(" or ") +
		"\n| comp count() as events by event_type"
	);
}
