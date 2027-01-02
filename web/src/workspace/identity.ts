import type { Item, Row } from "./win-data";
const groups = [4728, 4729, 4732, 4733, 4756, 4757];
const accounts = [4720, 4722, 4724, 4725, 4726, 4738, 4740, 4767];
export const categories = ["Kerberos", "NTLM", "Session", "Group", "Account"];
const valid = (s: string) =>
	typeof s === "string" &&
	!!s.trim() &&
	!/^(?:-|0x0+|S-1-0-0)$/i.test(s.trim());
const norm = (s: string) => (valid(s) ? s.trim().toLowerCase() : "");
export function analyze(items: Item[], tr: boolean) {
	const t = (a: string, b: string) => (tr ? a : b);
	const history = new Map<string, Pick<Item, "r" | "n">>(),
		attempts = new Map<string, Pick<Item, "r" | "n">[]>();
	return items.flatMap(({ r, n, ch }) => {
		const id = Number(r.EventID);
		const kind = [4768, 4769, 4771].includes(id)
			? 0
			: id === 4776
				? 1
				: [4624, 4625, 4648, 4672].includes(id)
					? 2
					: groups.includes(id)
						? 3
						: accounts.includes(id)
							? 4
							: -1;
		if (kind < 0 || ch !== "Security") return [];
		const who =
			kind === 3
				? r.MemberName || r.MemberSid
				: id === 4672
					? r.SubjectUserName
					: r.TargetUserName || (!r.SubjectUserName ? r.User : "");
		const subject = valid(who) ? who : kind === 3 ? r.MemberSid : "";
		const actor = r.SubjectUserName || "",
			target =
				kind === 3
					? r.TargetUserName || r.TargetSid
					: r.ServiceName || r.TargetServerName || "";
		const origin =
			[r.SourceIp, r.Workstation, r.WorkstationName, r.CallerComputerName].find(
				valid,
			) || "";
		const ms = Date.parse(r._time),
			host = norm(r.Computer);
		const key = (...args: string[]) => JSON.stringify(args.map(norm));
		const prior = (k: string, minutes: number) => {
			const e = history.get(k);
			if (e) {
				const delta = ms - Date.parse(e.r._time);
				if (delta > 0 && delta <= minutes * 60000) return e;
			}
		};
		const save = (k: string) => {
			if (Number.isFinite(ms)) history.set(k, { r, n });
		};
		const links: number[] = [],
			reasons: string[] = [];
		let rank = 0,
			advice = "";
		const flag = (level: number, msg: string) => {
			rank = Math.max(rank, level);
			reasons.push(msg);
		};
		if (kind === 0 || kind === 1) {
			const failed =
				id === 4771 ||
				(!!r.Status &&
					/^(0x)?[\da-f]+$/i.test(r.Status) &&
					parseInt(r.Status, 16) !== 0);
			advice =
				kind === 0
					? t(
							"Durum kodunu, istemci adresini ve istenen hizmeti doğrula.",
							"Check status, client and requested service.",
						)
					: t(
							"Kaynak iş istasyonunu doğrula. NTLM kaydı tek başına hedefi göstermez.",
							"Verify the source workstation. NTLM validation alone does not identify the destination.",
						);
			if (failed) flag(1, t("Doğrulama hatası", "Validation failure"));
			if (id === 4769 && ["0x17", "23"].includes(norm(r.TicketEncryptionType)))
				flag(
					1,
					t(
						"RC4 servis bileti. Eski uygulama uyumluluğunu kontrol et.",
						"RC4 service ticket. Review legacy compatibility.",
					),
				);
			if (
				failed &&
				valid(subject) &&
				valid(origin) &&
				host &&
				Number.isFinite(ms)
			) {
				const k = key(host, origin, String(kind), r.TargetDomainName, subject);
				const a = (attempts.get(k) || []).filter(
					(x) => ms - Date.parse(x.r._time) <= 300000,
				);
				if (a.length >= 2) {
					flag(
						2,
						t(
							"5 dk içinde aynı kaynak ve hesap için en az 3 hata",
							"At least 3 failures for this source and account in 5 min",
						),
					);
					links.push(...a.map((x) => x.n));
				}
				attempts.set(k, [...a.slice(-8), { r, n }]);
			}
		} else if (kind === 2) {
			advice = t(
				"Oturum türünü ve kaynağı kullanıcının göreviyle karşılaştır. Sistem hesaplarında özel yetkiler olağan olabilir.",
				"Compare logon type and origin with the user’s role. System accounts often receive privileges.",
			);
			if (id === 4625) flag(1, t("Başarısız oturum", "Failed sign-in"));
			if (id === 4648)
				flag(
					1,
					t("Açık kimlik bilgileri kullanıldı", "Explicit credentials used"),
				);
			if (id === 4624 && host && valid(r.TargetLogonId))
				save(key("session", host, r.TargetLogonId));
			if (id === 4672) {
				const e =
					host && valid(r.SubjectLogonId)
						? prior(key("session", host, r.SubjectLogonId), 5)
						: undefined;
				const same =
					e &&
					(valid(e.r.TargetUserSid) && valid(r.SubjectUserSid)
						? norm(e.r.TargetUserSid) === norm(r.SubjectUserSid)
						: valid(actor) &&
							norm(actor) === norm(e.r.TargetUserName) &&
							norm(r.SubjectDomainName) === norm(e.r.TargetDomainName));
				if (e && same) {
					links.push(e.n);
					flag(
						e.r.LogonType === "10" ? 2 : 1,
						e.r.LogonType === "10"
							? t(
									"Uzak etkileşimli oturuma özel yetkiler verildi",
									"Privileged remote interactive logon",
								)
							: t(
									"4624 ile eşleşen özel yetkiler",
									"Privileges linked to 4624",
								),
					);
				} else
					flag(
						1,
						t(
							"Özel yetkiler. Doğrulanmış 4624 bağı yok.",
							"Special privileges without a verified 4624 link.",
						),
					);
			}
		} else if (kind === 3) {
			const add = [4728, 4732, 4756].includes(id);
			const privileged =
				/^(S-1-5-32-544|S-1-5-21-\d+-\d+-\d+-(512|518|519))$/i.test(
					r.TargetSid || "",
				);
			advice = t(
				"Üye SID’sini, işlemi yapan hesabı ve değişiklik talebini doğrula. 4732/4733 yerel grupları da kapsar.",
				"Verify member SID, actor and change ticket. 4732/4733 can include local groups.",
			);
			flag(
				add && privileged ? 2 : 1,
				(add
					? t("Üye eklendi", "Member added")
					: t("Üye çıkarıldı", "Member removed")) +
					(privileged
						? t(" · ayrıcalıklı grup SID’si", " · privileged group SID")
						: ""),
			);
			if (add && valid(r.MemberSid)) {
				const e = prior(key("created", r.MemberSid), 30);
				if (e) {
					links.push(e.n);
					flag(
						2,
						t(
							"Aynı SID son 30 dk içinde oluşturuldu",
							"Same SID created within 30 min",
						),
					);
				}
			}
		} else {
			advice = t(
				"Hesap sahibini ve değişiklik kaydını doğrula. Kilitlenmeler için çağıran cihazı incele.",
				"Verify owner and change record. For lockouts, inspect the calling computer.",
			);
			if (id === 4720 && valid(r.TargetSid)) save(key("created", r.TargetSid));
			const i = accounts.indexOf(id);
			flag(
				1,
				(tr
					? [
							"Hesap oluşturuldu",
							"Hesap etkinleştirildi",
							"Parola sıfırlama girişimi",
							"Hesap devre dışı",
							"Hesap silindi",
							"Hesap değişti",
							"Hesap kilitlendi",
							"Kilit açıldı",
						]
					: [
							"Created",
							"Enabled",
							"Password reset attempt",
							"Disabled",
							"Deleted",
							"Changed",
							"Locked",
							"Unlocked",
						])[i],
			);
		}
		return [
			{
				n,
				r,
				kind,
				subject: subject || "",
				target,
				actor,
				origin,
				rank,
				links,
				reasons,
				advice,
			},
		];
	});
}
export function scenarios(tr: boolean) {
	const t = (a: string, b: string) => (tr ? a : b);
	const sid = "S-1-5-21-111-222-333-1234",
		user = {
			TargetUserName: "ada",
			TargetDomainName: "LAB",
			TargetUserSid: sid,
		};
	const packs: [string, string, [number, Row][]][] = [
		[
			t("Yeni yönetici", "New admin"),
			t(
				"4720 ile oluşturulan hesabın SID’sini 4728 içindeki MemberSid ile karşılaştır. Sonraki 4729 üyeliğin kaldırıldığını gösterir.",
				"Match the new account SID in 4720 to MemberSid in 4728. The later 4729 records removal.",
			),
			[
				[4720, { ...user, TargetSid: sid, SubjectUserName: "helpdesk" }],
				...[4728, 4729].map(
					(i) =>
						[
							i,
							{
								MemberSid: sid,
								MemberName: "CN=ada,DC=lab",
								SubjectUserName: "admin01",
								TargetUserName: "Domain Admins",
								TargetSid: "S-1-5-21-111-222-333-512",
							},
						] as [number, Row],
				),
			],
		],
		[
			t("Uzak oturum", "Remote logon"),
			t(
				"4672 için önceki 4624 kaydını aç. Aynı cihaz, oturum kimliği ve kullanıcı SID’si bağı destekler. Yetki listesini görevle karşılaştır.",
				"Open the 4624 preceding 4672. Host, logon ID and user SID agree. Compare privileges with the assigned role.",
			),
			[
				[
					4624,
					{
						...user,
						TargetLogonId: "0x105",
						LogonType: "10",
						IpAddress: "192.0.2.18",
					},
				],
				[
					4672,
					{
						SubjectUserName: "ada",
						SubjectUserSid: sid,
						SubjectLogonId: "0x105",
						PrivilegeList: "SeBackupPrivilege",
					},
				],
			],
		],
		[
			"Kerberos",
			t(
				"4771 hatalarını ve 4769 hizmet adını incele. RC4 kullanımı eski uygulamadan kaynaklanabilir.",
				"Inspect 4771 failures and the 4769 service name. RC4 may reflect legacy software.",
			),
			[
				...Array.from({ length: 3 }, (): [number, Row] => [
					4771,
					{ ...user, IpAddress: "192.0.2.24", Status: "0x18" },
				]),
				[
					4769,
					{
						...user,
						ServiceName: "LAB-FS$",
						TicketEncryptionType: "0x17",
						Status: "0x0",
					},
				],
			],
		],
		[
			"NTLM",
			t(
				"WS-03 kaynaklı üç hatayı ve kilitlenmeyi incele. WS-09 başarısı başka bir cihazdan geldi. Kayıtlı eski parolaları kontrol et.",
				"Review three failures from WS-03 and the lockout. Success originated from WS-09. Check stale credentials.",
			),
			[
				...Array.from({ length: 3 }, (): [number, Row] => [
					4776,
					{ TargetUserName: "ada", Workstation: "WS-03", Status: "0xC000006A" },
				]),
				[4740, { ...user, CallerComputerName: "WS-03" }],
				[4776, { TargetUserName: "ada", Workstation: "WS-09", Status: "0x0" }],
			],
		],
	];
	return packs.map(([name, note, data]) => ({
		name,
		note,
		data: data.map(([EventID, fields], i) => ({
			EventID,
			Computer: "DC-01",
			Channel: "Security",
			_time: new Date(Date.UTC(2026, 1, 14, 9, i)).toISOString(),
			...fields,
		})),
	}));
}
