import PostalMime from "postal-mime";
import { Parser } from "htmlparser2";
async function sha(data: ArrayBuffer) {
	return Array.from(
		new Uint8Array(await crypto.subtle.digest("SHA-256", data)),
		(b) => b.toString(16).padStart(2, "0"),
	).join("");
}
export async function analyze(raw: ArrayBuffer, tr: boolean) {
	const t = (a: string, b: string) => (tr ? a : b);
	if (!raw.byteLength || raw.byteLength > 10485760) throw Error();
	const m = await new PostalMime({
		maxHeadersSize: 262144,
		maxNestingDepth: 20,
		maxPartCount: 300,
		forceRfc822Attachments: true,
	}).parse(raw);
	const get = (key: string) =>
		m.headers.filter((h) => h.key === key).map((h) => h.value);
	if (
		!m.headers.some((h) =>
			/^(from|to|subject|date|received|message-id|authentication-results|dkim-signature|return-path|received-spf)$/.test(
				h.key,
			),
		)
	)
		throw Error();
	const findings: { level: number; reason: string; evidence: string }[] = [];
	function flag(level: number, reason: string, evidence: string) {
		if (findings.length < 100)
			findings.push({ level, reason, evidence: evidence.slice(0, 500) });
		else throw Error();
	}
	const domain = (s?: string) => s?.split("@").pop()?.toLowerCase();
	const from = domain(m.from?.address);
	if (!from || get("from").length !== 1)
		flag(
			1,
			t("Gönderen eksik veya birden fazla", "Missing or multiple From headers"),
			get("from").join(" · "),
		);
	for (const a of m.replyTo || [])
		if (from && a.address && domain(a.address) !== from)
			flag(
				1,
				t("Yanıt farklı bir alana gidiyor", "Different reply domain"),
				from + " → " + a.address,
			);
	const auth = get("authentication-results").map((line) => {
		const results = Array.from(
			line.matchAll(/(?:^|;)\s*(spf|dkim|dmarc|arc)\s*=\s*([\w-]+)/gi),
			(x) => x[1].toLowerCase() + "=" + x[2].toLowerCase(),
		);
		for (const r of results)
			if (/=(fail|softfail|permerror)$/.test(r))
				flag(
					r === "dmarc=fail" ? 2 : 1,
					t("Başlıkta olumsuz sonuç", "Negative reported result"),
					r + " · " + line.split(";")[0],
				);
		return { server: line.split(";")[0], results, raw: line };
	});
	const route = get("received")
		.reverse()
		.map((raw, i) => {
			const date = raw.includes(";")
				? raw.slice(raw.lastIndexOf(";") + 1).trim()
				: "";
			const part = (name: string) =>
				raw.match(new RegExp("(?:^|\\s)" + name + "\\s+([^\\s;]+)", "i"))?.[1];
			return {
				hop: i + 1,
				from: part("from"),
				by: part("by"),
				protocol: part("with"),
				addresses: raw.match(/\[[\da-f:.]+\]/gi),
				date,
				utc: Number.isFinite(Date.parse(date))
					? new Date(date).toISOString()
					: null,
				raw,
			};
		});
	const links: { type: string; target: string; host: string; label: string }[] =
		[];
	function link(type: string, target: string, label = "") {
		if (!target || target.startsWith("cid:") || target.startsWith("#")) return;
		if (links.length >= 1000) throw Error();
		let host = "";
		try {
			const url = new URL(target);
			host = url.hostname;
			if (url.username || url.password)
				flag(
					2,
					t("URL içinde kullanıcı bilgisi", "URL contains user information"),
					target,
				);
			if (/(^|\.)xn--|^\[|^\d+\.\d+\.\d+\.\d+$/.test(host))
				flag(
					1,
					t("IP veya uluslararası alan adı", "IP or international domain"),
					host,
				);
			if (
				!["https:", "mailto:", "tel:"].includes(url.protocol) &&
				type !== "img"
			)
				flag(
					1,
					t("Bağlantı protokolünü incele", "Inspect link protocol"),
					url.protocol,
				);
			if (
				/^https?:\/\//i.test(label.trim()) &&
				new URL(label.trim()).hostname !== host
			)
				flag(
					2,
					t(
						"Görünen ve gerçek hedef farklı",
						"Displayed and actual destination differ",
					),
					label + " → " + target,
				);
		} catch {}
		links.push({ type, target, host, label });
	}
	let anchor: { href: string; label: string } | undefined;
	let visible = "";
	const parser = new Parser({
		onopentag(tag, a) {
			if (tag === "a") anchor = { href: a.href || "", label: "" };
			if (tag === "form")
				flag(2, t("E-postada form var", "Embedded form"), a.action || tag);
			if (tag === "input" && a.type?.toLowerCase() === "password")
				flag(2, t("Parola isteyen alan", "Password field"), tag);
			if (["iframe", "script"].includes(tag))
				flag(2, t("Etkin içerik", "Active content"), tag);
			if (a.src || a.action) link(tag, a.src || a.action);
		},
		ontext(s) {
			visible += s;
			if (anchor) anchor.label += s;
		},
		onclosetag(tag) {
			if (tag === "a" && anchor) {
				link("a", anchor.href, anchor.label);
				anchor = undefined;
			}
		},
	});
	parser.end(m.html || "");
	for (const x of (m.text || "").matchAll(/https?:\/\/[^\s<>"']+/gi))
		link("text", x[0]);
	const body = [m.subject, m.text, visible].join("\n");
	if (/\b(urgent|immediately|acil|hemen|suspended)\b/i.test(body))
		flag(
			1,
			t("Acele ettiren dil", "Urgency language"),
			t("Konu veya ileti metni", "Subject or body"),
		);
	if (/[\u202a-\u202e\u2066-\u2069]/.test(body))
		flag(
			1,
			t("Yazı yönü denetim karakteri", "Bidirectional control character"),
			"Unicode",
		);
	const files = [];
	for (const a of m.attachments) {
		const { content, ...meta } = a;
		if (!(content instanceof ArrayBuffer)) throw Error();
		const name = a.filename || "";
		if (
			/\.(exe|vbs|scr|cmd|bat|js|hta|lnk|ps1|msi|docm|xlsm|iso)$/i.test(name) ||
			/^[Mm][Zz]/.test(new TextDecoder().decode(content.slice(0, 2)))
		)
			flag(
				2,
				t(
					"Çalıştırılabilir veya makrolu ek",
					"Executable or macro-capable attachment",
				),
				name || a.mimeType,
			);
		else if (/\.(zip|rar|7z|html?|eml)$/i.test(name))
			flag(
				1,
				t("İçeriği ayrıca incelenmeli", "Requires separate inspection"),
				name,
			);
		files.push({
			...meta,
			bytes: content.byteLength,
			sha256: await sha(content),
		});
	}
	const level = Math.max(0, ...findings.map((f) => f.level));
	return {
		generatedUTC: new Date().toISOString(),
		sha256: await sha(raw),
		bytes: raw.byteLength,
		verdict: [
			t("Belirgin işaret bulunmadı", "No obvious indicators"),
			t("İnceleme gerekli", "Review needed"),
			t("Yüksek öncelikli inceleme", "High priority review"),
		][level],
		scope:
			m.html || m.text || files.length
				? t("İleti ve başlıklar", "Message and headers")
				: t("Yalnızca başlıklar", "Headers only"),
		limits: t(
			"Güvenlik garantisi yoktur. Kimlik doğrulama sonuçları ve rota, iletinin iddialarıdır. DNS, imza, itibar ve zararlı yazılım doğrulaması yapılmadı. Arşivler açılmadı.",
			"No safety guarantee. Authentication and routing are reported claims. No DNS, signature, reputation or malware verification. Archives remain closed.",
		),
		action: level
			? t(
					"Bağlantıları ve ekleri açmayın. Göndereni bağımsız bir kanaldan doğrulayın.",
					"Do not open links or attachments. Verify the sender independently.",
				)
			: t(
					"Beklenmeyen istekleri ayrı bir kanaldan doğrulayın.",
					"Confirm unexpected requests independently.",
				),
		findings,
		identity: {
			subject: m.subject,
			from: m.from,
			sender: m.sender,
			replyTo: m.replyTo,
			returnPath: m.returnPath,
			to: m.to,
			cc: m.cc,
			bcc: m.bcc,
			deliveredTo: m.deliveredTo,
			date: m.date,
			messageId: m.messageId,
			references: m.references,
			inReplyTo: m.inReplyTo,
		},
		auth,
		route,
		links,
		files,
		headers: m.headers,
		text: m.text || visible,
		html: m.html || "",
	};
}
