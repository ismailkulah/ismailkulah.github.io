import MsgReader from "@kenjiuno/msgreader";
import jsQR from "jsqr";
import { toUnicode } from "punycode/punycode.js";
import init, { Compiler } from "@virustotal/yara-x";
import type PostalMime from "postal-mime";

type Flag = (level: number, reason: string, evidence: string) => void;
type T = (a: string, b: string) => string;
export async function outlook(parser: PostalMime, raw: ArrayBuffer) {
	const Reader =
		(MsgReader as unknown as { default?: typeof MsgReader }).default ||
		MsgReader;
	const reader = new Reader(raw);
	const msg = reader.getFileData();
	if (
		msg.error ||
		!(msg.headers || msg.subject || msg.body || msg.html || msg.bodyHtml)
	)
		throw Error("MSG");
	const mail = await parser.parse((msg.headers || "").trim() + "\r\n\r\n");
	const address = msg.senderSmtpAddress || msg.senderEmail || "";
	if (!mail.from && address)
		mail.from = { address, name: msg.senderName || "" };
	mail.subject = msg.subject || mail.subject;
	mail.messageId = msg.messageId || mail.messageId;
	mail.date = mail.date || msg.messageDeliveryTime || msg.clientSubmitTime;
	mail.text = msg.body || "";
	mail.html =
		msg.bodyHtml || (msg.html ? new TextDecoder().decode(msg.html) : "");
	if (!mail.to?.length)
		mail.to = (msg.recipients || [])
			.filter((x) => x.recipType === "to")
			.map((x) => ({
				name: x.name || "",
				address: x.smtpAddress || x.email || "",
			}));
	if ((msg.attachments?.length || 0) > 300) throw Error("MSG limit");
	let bytes = 0;
	mail.attachments = (msg.attachments || []).map((x) => {
		const a = reader.getAttachment(x);
		bytes += a.content.length;
		if (bytes > 15728640) throw Error("MSG limit");
		return {
			filename: a.fileName || x.fileName || null,
			mimeType: x.attachMimeTag || "application/octet-stream",
			content: new Uint8Array(a.content).buffer,
			disposition: "attachment",
			contentId: x.pidContentId,
		};
	});
	return mail;
}
function archive(buf: ArrayBuffer) {
	const v = new DataView(buf),
		len = v.byteLength;
	const u = (p: number) => v.getUint16(p, true),
		d = (p: number) => v.getUint32(p, true);
	let end = len - 22;
	while (end >= Math.max(0, len - 65557) && d(end) !== 0x06054b50) end--;
	if (
		end < Math.max(0, len - 65557) ||
		u(end + 8) !== u(end + 10) ||
		u(end + 10) > 500 ||
		d(end + 16) + d(end + 12) > end
	)
		throw Error();
	let p = d(end + 16),
		names = 0;
	const entries = [];
	for (let i = 0; i < u(end + 10); i++) {
		if (p + 46 > end || d(p) !== 0x02014b50) throw Error();
		const n = u(p + 28);
		names += n;
		if (names > 100000 || p + 46 + n > end) throw Error();
		const name = new TextDecoder().decode(new Uint8Array(buf, p + 46, n));
		entries.push({
			name,
			encrypted: !!(u(p + 8) & 1),
			bytes: d(p + 24),
			compressed: d(p + 20),
		});
		p += 46 + n + u(p + 30) + u(p + 32);
	}
	return entries;
}
export async function makeScanner(source: string) {
	if (!source.trim()) return;
	if (source.length > 50000) throw Error("YARA-X 50 KB");
	await init();
	const c = new Compiler();
	c.addSource(source);
	const rules = c.build(),
		scanner = rules.scanner();
	scanner.setMaxMatchesPerPattern(4);
	return (bytes: Uint8Array) => {
		const result = scanner.scan(bytes);
		if (!result.valid) throw Error("YARA-X");
		return result.matches.map(
			(x: { identifier: string }) => x.identifier,
		) as string[];
	};
}
export async function inspectPart(
	buf: ArrayBuffer,
	name: string,
	flag: Flag,
	t: T,
	scan?: (bytes: Uint8Array) => string[],
) {
	const bytes = new Uint8Array(buf);
	const prefix = Array.from(bytes.slice(0, 8), (x) =>
		x.toString(16).padStart(2, "0"),
	).join("");
	const raw = new TextDecoder("windows-1252").decode(
		bytes.subarray(0, 2097152),
	);
	const formats = [
		["4d5a", "PE", "exe dll scr com"],
		["25504446", "PDF", "pdf"],
		["504b0304", "ZIP", "zip docx docm xlsx xlsm pptx pptm jar odt"],
		["d0cf11e0a1b11ae1", "OLE", "doc xls ppt msg msi"],
		["89504e47", "PNG", "png"],
		["ffd8ff", "JPEG", "jpeg jpg"],
		["47494638", "GIF", "gif"],
		["52617221", "RAR", "rar"],
		["377abcaf271c", "7z", "7z"],
	];
	const fmt =
		formats.find((x) => prefix.startsWith(x[0])) ||
		(/^\s*<(?:!doctype html|html|script|body|form)\b/i.test(raw)
			? ["", "HTML", "html htm"]
			: undefined);
	const signature = fmt?.[1] || "?";
	const ext = name.split(".").pop()?.toLowerCase();
	const notes: string[] = [];
	const warn = (reason: string, detail = "", severity = 2) =>
		flag(severity, reason, name + " · " + detail);
	if (fmt && name.includes(".") && ext && !fmt[2].split(" ").includes(ext))
		warn(t("Uzantı ve imza farklı", "Extension/signature mismatch"), signature);
	if (/[\u202a-\u202e\u2066-\u2069]/.test(name))
		warn(t("Dosya adında yön kontrolü", "Filename direction control"));
	let entries: ReturnType<typeof archive> = [];
	if (signature === "ZIP") {
		try {
			entries = archive(buf);
		} catch {
			notes.push(
				t(
					"ZIP dizini okunamadı veya 500 kayıt sınırı aşıldı",
					"Unreadable ZIP or over 500 entries",
				),
			);
		}
		const dangerous = entries.filter(
			(e) =>
				/\.(exe|js|vbs|lnk|hta|ps1|scr|cmd|bat|iso)$/i.test(e.name) ||
				/(^|[\\/])\.\.([\\/]|$)/.test(e.name),
		);
		if (dangerous.length)
			warn(
				t("ZIP içinde riskli dosya veya yol", "Risky ZIP member or path"),
				dangerous.map((x) => x.name).join(", "),
			);
		if (entries.some((e) => e.encrypted))
			warn(t("Şifreli ZIP girdisi", "Encrypted ZIP entry"), "", 1);
	}
	if (["7z", "RAR"].includes(signature))
		notes.push(t("Yalnızca imza", "Signature only"));
	if (
		entries.some((e) => /vbaProject\.bin$/i.test(e.name)) ||
		(signature === "OLE" &&
			/VBA|_VBA_PROJECT|Macros/i.test(raw.replaceAll("\0", "")))
	)
		warn(t("Office VBA göstergesi", "Office VBA indicator"), "VBA");
	const pdf =
		signature === "PDF"
			? [
					...new Set(
						raw
							.replace(/#([a-f0-9]{2})/gi, (_, n) =>
								String.fromCharCode(parseInt(n, 16)),
							)
							.match(
								/\/(?:JavaScript|JS|OpenAction|Launch|EmbeddedFile|AA|RichMedia|URI)\b/g,
							) || [],
					),
				]
			: [];
	if (pdf.some((x) => x !== "/URI"))
		warn(
			t("PDF etkin içerik göstergesi", "PDF active content indicator"),
			pdf.join(" "),
		);
	if (
		(signature === "HTML" || /\.html?$/i.test(name)) &&
		/(?:atob\s*\(|fromCharCode|data:.*?base64)/i.test(raw) &&
		/(Blob\s*\(|createObjectURL|download\s*=)/i.test(raw)
	)
		warn("HTML smuggling · " + t("olası", "possible"));
	let qr = "";
	if (["PNG", "JPEG", "GIF"].includes(signature)) {
		try {
			const image = await createImageBitmap(new Blob([buf]));
			try {
				if (image.width * image.height > 12000000) throw Error();
				const ratio = Math.min(1, 1600 / Math.max(image.width, image.height));
				const canvas = new OffscreenCanvas(
					Math.max(1, Math.round(image.width * ratio)),
					Math.max(1, Math.round(image.height * ratio)),
				);
				const ctx = canvas.getContext("2d")!;
				ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
				qr =
					jsQR(
						ctx.getImageData(0, 0, canvas.width, canvas.height).data,
						canvas.width,
						canvas.height,
					)?.data || "";
				if (qr) warn(t("QR içeriğini incele", "Inspect QR content"), qr, 1);
			} finally {
				image.close();
			}
		} catch {
			notes.push(t("QR okunamadı", "QR unavailable"));
		}
	}
	const yara = scan?.(bytes);
	if (yara?.length) warn("YARA-X", yara.join(", "));
	return { signature, entries, pdf, qr, yara, notes };
}

export function domainInfo(host: string) {
	let unicode = host;
	try {
		unicode = toUnicode(host);
	} catch {}
	const mixed = unicode
		.split(".")
		.some((s) => /[a-z]/i.test(s) && /[\u0370-\u052f]/.test(s));
	const skeleton = unicode
		.normalize("NFKD")
		.toLowerCase()
		.replace(/[\u0300-\u036f]/g, "")
		.replace(
			/[аесорхуіӏοα01]/g,
			(x) => "aecopxyiloaol"["аесорхуіӏοα01".indexOf(x)],
		);
	return { unicode, mixed, skeleton };
}
