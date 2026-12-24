import qrcode from "qrcode-generator";
import { zipSync, strToU8 } from "fflate";
export const lessons = [
	[
		"01",
		"Normal ileti",
		"Routine mail",
		"Aynı gönderici ve yanıt alanını, olumlu geçit sonuçlarını ve iki aktarımı incele. Pass tek başına güvenlik garantisi değildir.",
		"Compare matching domains, positive gateway results and two hops. Pass alone cannot establish safety.",
	],
	[
		"02",
		"Sahte gönderen",
		"Spoofing",
		"Reply-To farklı bir alana gidiyor. DMARC başarısız ve görünen bağlantı gerçek hedefle uyuşmuyor. Üç sinyali birlikte değerlendir.",
		"Reply-To crosses domains, DMARC fails and the displayed link differs. Assess the three signals together.",
	],
	[
		"03",
		"Taklit alan adı",
		"Lookalike",
		"PayPal adındaki ikinci harf Kiril alfabesinden. ASCII ve Unicode gösterimlerini karşılaştır. Yönlendirme parametresi farklı bir hedef içeriyor.",
		"The second letter in PayPal is Cyrillic. Compare ASCII and Unicode and inspect the redirect parameter.",
	],
	[
		"04",
		"QR ile yönlendirme",
		"QR phishing",
		"Görseldeki QR yerel olarak çözülür. QR satırında hedefi kontrol et. Kodu telefonla okutmana gerek yok.",
		"The image is decoded locally. Inspect the QR destination without using a phone.",
	],
	[
		"05",
		"PDF ve uzantı",
		"PDF mismatch",
		"Fatura görsel gibi adlandırılmış fakat PDF imzası ve OpenAction metni taşıyor. Örnek yalnızca işaret dizileri içerir.",
		"An invoice has an image extension but a PDF signature and OpenAction marker. This is an inert fixture.",
	],
	[
		"06",
		"Office ve ZIP",
		"Office and ZIP",
		"Arşivdeki vbaProject.bin adı VBA göstergesidir. Makro çalıştırılmaz. Örnek, işaret metni içeren eğitim arşividir.",
		"A vbaProject.bin entry suggests VBA. The training archive contains placeholder text only.",
	],
	[
		"07",
		"HTML ve YARA",
		"HTML and YARA",
		"HTML ekinde veri çözme ve dosya üretme göstergelerini bul. Eğitim kuralı zararsız TRAINING_MARKER_42 metnini yakalar.",
		"Find decoding and file generation indicators. The training rule matches a harmless marker.",
	],
	[
		"08",
		"Yanlış alarm",
		"False positive",
		"Bülten farklı bir yanıt alanı ve izleme bağlantısı kullanıyor. Liste kimliği ve güvenilir geçit sonuçlarını doğrulamadan karar verme.",
		"A newsletter uses another reply domain and tracked links. Check List-ID and trusted gateway results before deciding.",
	],
];
export function example(i: number) {
	const head = [
		"From: " + (i === 2 ? "PayPal" : "Support") + " <support@example.org>",
		"To: Ada <ada@example.test>",
		"Subject: " +
			[
				"Weekly agenda",
				"Urgent account review",
				"Account update",
				"QR invitation",
				"Invoice",
				"Quarterly report",
				"Shared document",
				"Monthly newsletter",
			][i],
		"Message-ID: <lab-" + i + "@example.org>",
		"Date: Tue, 15 Dec 2026 09:59:59 +0000",
		"Received: from relay.example.org [192.0.2.9] by mx.example.test with ESMTP; Tue, 15 Dec 2026 10:00:04 +0000",
		"Received: from mail.example.org [192.0.2.8] by relay.example.org with ESMTP; Tue, 15 Dec 2026 10:00:00 +0000",
		"Authentication-Results: mx.example.test; " +
			(i === 1
				? "spf=softfail; dkim=fail; dmarc=fail; arc=none"
				: "spf=pass; dkim=pass; dmarc=pass; arc=none"),
		"MIME-Version: 1.0",
	];
	if (i === 1 || i === 7) head.push("Reply-To: desk@example.net");
	if (i === 7) head.push("List-ID: <news.example.org>");
	const body = [
		"Weekly meeting at 10:00.",
		'<a href="https://other.invalid/">https://example.org/</a>',
		'<a href="https://pаypal.invalid/go?next=https%3A%2F%2Fother.invalid%2F">Review</a>',
		"See invitation.",
		"Invoice attached.",
		"Report attached.",
		"Open shared file.",
		'<a href="https://news.example.net/go?url=https%3A%2F%2Fexample.org">Newsletter</a>',
	][i];
	const html = ["Content-Type: text/html; charset=utf-8", "", body];
	if (i < 3 || i === 7) return [...head, ...html].join("\r\n");
	let content = "",
		mime = "",
		name = "";
	if (i === 3) {
		const q = qrcode(0, "M");
		q.addData("https://qr.invalid/verify");
		q.make();
		content = q.createDataURL(6, 24).split(",")[1];
		mime = "image/gif";
		name = "invite.gif";
	}
	if (i === 4) {
		content = btoa("%PDF-1.4\n% training /OpenAction /JavaScript\n%%EOF");
		mime = "image/png";
		name = "invoice.png";
	}
	if (i === 5) {
		content = btoa(
			String.fromCharCode(
				...zipSync({
					"word/vbaProject.bin": strToU8("training only"),
					"word/document.xml": strToU8("<demo/>"),
				}),
			),
		);
		mime = "application/octet-stream";
		name = "report.docm";
	}
	if (i === 6) {
		content = btoa(
			"<html><body>TRAINING_MARKER_42 <!-- inert indicators: atob( Blob( --></body></html>",
		);
		mime = "text/html";
		name = "share.html";
	}
	return [
		...head,
		'Content-Type: multipart/mixed; boundary="ik-test"',
		"",
		"--ik-test",
		...html,
		"--ik-test",
		"Content-Type: " + mime,
		"Content-Disposition: attachment; filename=" + name,
		"Content-Transfer-Encoding: base64",
		"",
		content,
		"--ik-test--",
		"",
	].join("\r\n");
}
