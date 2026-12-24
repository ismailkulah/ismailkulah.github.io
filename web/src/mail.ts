import { domainInfo, inspectPart, outlook } from "./mail-pro";
import PostalMime from "postal-mime";
import { Parser } from "htmlparser2";
async function sha(data: ArrayBuffer) {
	return Array.from(
		new Uint8Array(await crypto.subtle.digest("SHA-256", data)),
		(b) => b.toString(16).padStart(2, "0"),
	).join("");
}
export async function analyze(
	raw: ArrayBuffer,
	tr: boolean,
	scan?: (b: Uint8Array) => string[],
) {
	const t = (a: string, b: string) => (tr ? a : b);
	if (!raw.byteLength || raw.byteLength > 10485760) throw Error();
	const parserMime = new PostalMime({
		maxHeadersSize: 262144,
		maxNestingDepth: 20,
		maxPartCount: 300,
		forceRfc822Attachments: true,
	});
	const msg =
		new DataView(raw).byteLength >= 8 &&
		new DataView(raw).getUint32(0) === 0xd0cf11e0;
	const m = msg ? await outlook(parserMime, raw) : await parserMime.parse(raw);
	type NodeInfo = {
		contentType: { value: string };
		contentTransferEncoding: { encoding: string };
		contentDisposition: { value: string };
		childNodes: NodeInfo[];
	};
	const tree: string[] = [];
	function walk(node: NodeInfo, path: string) {
		tree.push(
			[
				path,
				node.contentType.value,
				node.contentTransferEncoding.encoding,
				node.contentDisposition.value,
			]
				.filter(Boolean)
				.join(" · "),
		);
		node.childNodes.forEach((n, i) => walk(n, path + "." + (i + 1)));
	}
	const root = (parserMime as unknown as { root?: NodeInfo }).root;
	if (!msg && root) walk(root, "1");
	const get = (key: string) =>
		m.headers.filter((h) => h.key === key).map((h) => h.value);
	if (
		!msg &&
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
	if (!from || (!msg && get("from").length !== 1))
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
	const displayAddress = m.from?.name?.match(/[^\s@]+@([a-z0-9.-]+)/i)?.[1];
	if (displayAddress && displayAddress.toLowerCase() !== from)
		flag(
			2,
			t(
				"Görünen ad farklı bir adres içeriyor",
				"Display name includes a different address",
			),
			m.from?.name || "",
		);
	const auth = [
		...get("authentication-results"),
		...get("arc-authentication-results"),
		...get("received-spf").map((line) => "Received-SPF; spf=" + line),
		...get("arc-seal").map(
			(line) =>
				"ARC-Seal; arc=" + (line.match(/\bcv=([a-z]+)/i)?.[1] || "none"),
		),
	].map((line) => {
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
		if (
			/^data:image\//i.test(target) ||
			!target ||
			target.startsWith("cid:") ||
			target.startsWith("#")
		)
			return;
		if (links.length >= 1000) throw Error();
		let host = "";
		try {
			const url = new URL(target.startsWith("//") ? "https:" + target : target);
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
			if (
				tag === "a" &&
				/display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px)?(?:;|$)/i.test(
					a.style || "",
				)
			)
				flag(
					1,
					t("Gizlenmiş HTML bağlantısı", "Hidden HTML link"),
					a.href || "",
				);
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
	if (
		m.html &&
		/(?:atob\s*\(|fromCharCode|data:[^,]{1,100}base64)/i.test(m.html) &&
		/(Blob\s*\(|createObjectURL|download\s*=)/i.test(m.html)
	)
		flag(2, t("Olası HTML smuggling", "Possible HTML smuggling"), "HTML");
	const files = [];
	const inlineImages = [
		...(m.html || "").matchAll(
			/<img\b[^>]*?\bsrc=["']data:image\/(png|jpeg|gif);base64,([a-z0-9+/=\s]+)["']/gi,
		),
	].slice(0, 12);
	for (const [, ext, b64] of inlineImages) {
		try {
			m.attachments.push({
				filename: "inline." + ext,
				mimeType: "image/" + ext,
				disposition: "inline",
				content: Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)).buffer,
			});
		} catch {}
	}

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
		const detail = await inspectPart(content, name, flag, t, scan);
		if (/^https?:\/\//i.test(detail.qr)) link("QR", detail.qr);
		files.push({
			...detail,
			...meta,
			bytes: content.byteLength,
			sha256: await sha(content),
		});
	}
	const brands = [
		"microsoft",
		"paypal",
		"google",
		"apple",
		"amazon",
		"netflix",
		"dhl",
		"dropbox",
		"adobe",
	];
	const domains = new Map<string, ReturnType<typeof domainInfo>>();
	function check(host: string, display = "") {
		if (!host || domains.has(host)) return;
		const info = domainInfo(host);
		domains.set(host, info);
		if (info.mixed)
			flag(
				2,
				t("Karışık alfabe", "Mixed scripts"),
				host + " → " + info.unicode,
			);
		for (const brand of brands) {
			if (
				(info.skeleton.includes(brand) ||
					display.toLowerCase().includes(brand)) &&
				host !== brand + ".com" &&
				!host.endsWith("." + brand + ".com")
			) {
				flag(
					1,
					t("Olası marka taklidi", "Possible brand impersonation"),
					brand + " · " + host,
				);
			}
		}
	}
	if (from) check(from, m.from?.name);
	for (const a of m.replyTo || [])
		if (a.address) check(domain(a.address) || "");
	for (const x of links.slice()) {
		check(x.host);
		try {
			const u = new URL(x.target);
			for (const [key, v] of u.searchParams) {
				if (
					!/^https?:\/\//i.test(v) ||
					!/^([ur]|url|next|target|dest|destination|continue|return|returnurl|redirect(_uri|_url)?|link)$/i.test(
						key,
					)
				)
					continue;
				const nested = new URL(v);
				if (nested.hostname !== x.host)
					flag(
						1,
						t(
							"Başka alana yönlendirme parametresi",
							"Cross-domain redirect parameter",
						),
						x.host + " → " + nested.hostname,
					);
				link("redirect · " + key, v);
				check(nested.hostname);
			}
		} catch {}
	}
	const signals = new Map<string, number>();
	for (const f of findings)
		signals.set(
			f.reason,
			Math.max(signals.get(f.reason) || 0, f.level === 2 ? 35 : 12),
		);
	const score = Math.min(
		100,
		[...signals.values()].reduce((a, b) => a + b, 0),
	);
	const level = score >= 35 ? 2 : score ? 1 : 0;
	for (const hop of route)
		for (const h of [hop.from, hop.by])
			if (h && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(h) && !domains.has(h))
				domains.set(h, domainInfo(h));
	const indicators = [
		...Array.from(domains, ([value, info]) => ({
			type: "domain",
			value,
			detail: info.unicode,
		})),
		...links.map((l) => ({ type: "URL", value: l.target, detail: l.type })),
		...files.map((f) => ({
			type: "SHA256",
			value: f.sha256,
			detail: f.filename || "—",
		})),
	];
	for (const hop of route)
		for (const ip of hop.addresses || [])
			indicators.push({
				type: "IP",
				value: ip.slice(1, -1),
				detail: "Received #" + hop.hop,
			});
	for (const host of domains.keys())
		if (/^\d+\.\d+\.\d+\.\d+$|^\[/.test(host))
			indicators.push({
				type: "IP",
				value: host.replace(/[\[\]]/g, ""),
				detail: "URL",
			});
	const techniques = [
		...(level && links.some((x) => ["QR", "a", "text"].includes(x.type))
			? ["T1566.002"]
			: []),
		...(level && files.length ? ["T1566.001"] : []),
	];
	const caveats = [
		...(files.some((f) => f.qr)
			? [
					t(
						"QR görüntülü bilet ve davetler meşru olabilir. Çözülen hedefi doğrula.",
						"Tickets can contain legitimate QR codes. Verify the decoded destination.",
					),
				]
			: []),
		...(files.some((f) => f.yara?.length)
			? [
					t(
						"Kural eşleşmesi tek başına zararlılık kanıtı değildir. Kuralın ne aradığını kontrol et.",
						"A rule match alone does not establish maliciousness. Review its conditions.",
					),
				]
			: []),
		t(
			"Yönlendirme veya posta listesi SPF ve yanıt adresini etkileyebilir. Güvendiğin posta geçidinin sonuçlarını kontrol et.",
			"Forwarding and mailing lists can change SPF and replies. Check trusted gateway results.",
		),
		t(
			"Marka, QR ve imza eşleşmelerini iş bağlamı ve onaylı alanlarla karşılaştır.",
			"Compare brand, QR and signature signals with approved domains and business context.",
		),
	];
	const actions = [
		t(
			"Özgün iletiyi ve SHA-256 özetini koru. Message-ID ve göndereni posta günlüklerinde ara.",
			"Preserve the original and SHA-256. Search mail logs by Message-ID and sender.",
		),
		...(links.length
			? [
					t(
						"Hedef alanları proxy ve DNS günlükleriyle karşılaştır. Kullanıcı etkileşimini doğrula.",
						"Check destination domains in proxy and DNS logs. Confirm interaction.",
					),
				]
			: []),
		...(files.length
			? [
					t(
						"Ek özetlerini EDR üzerinde ara. Çalıştırma izlerini kontrol et.",
						"Search EDR for attachment hashes and execution evidence.",
					),
				]
			: []),
		...(level === 2
			? [
					t(
						"Doğrulanırsa benzer iletileri karantinaya al. Kimlik bilgisi girildiyse müdahale prosedürünü başlat.",
						"If confirmed, quarantine related mail. Follow incident procedures for credential exposure.",
					),
				]
			: []),
	];
	const summary =
		t("Öncelik", "Priority") +
		" " +
		score +
		"/100 · " +
		(m.from?.address || "?") +
		" · " +
		links.length +
		t(" bağlantı", " links") +
		" · " +
		files.length +
		t(" ek", " attachments") +
		" · " +
		(findings.slice().sort((a, b) => b.level - a.level)[0]?.reason ||
			t("Belirgin sinyal yok", "No obvious signals"));

	return {
		summary,
		score,
		signals: [...signals],
		techniques,
		caveats,
		actions,
		indicators,
		format: msg ? "MSG" : "EML / RFC 5322",
		mime: {
			root: get("content-type"),
			tree,
			text: !!m.text,
			html: !!m.html,
			parts: files.map((x) => ({
				type: x.mimeType,
				filename: x.filename,
				disposition: x.disposition,
				bytes: x.bytes,
			})),
		},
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
			"Güvenlik garantisi yoktur. Kimlik doğrulama sonuçları ve rota, iletinin iddialarıdır. DNS, imza, itibar ve zararlı yazılım doğrulaması yapılmadı. ZIP için dosya listesi, PDF ve HTML için ilk 2 MiB incelenir.",
			"No safety guarantee. Authentication and routing are reported claims. No DNS, signature, reputation or malware verification. ZIP directory only. PDF and HTML inspection covers the first 2 MiB.",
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
