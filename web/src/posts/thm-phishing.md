---
tr: "Phishing Emails in Action · Sahte belge bildirimi"
en: "Phishing Emails in Action · A fake document notice"
tag: "TryHackMe"
date: "2027-01-02"
kind: "walkthrough"
---
<div lang="tr" class="study">
<small>TryHackMe　 /　 Kaynaklı çözüm notları</small>
<p>Belge bildirimindeki görünen marka, buton hedefi ve son oturum ekranını ayrı kanıtlar olarak kaydet. Bağlantıyı açmadan özgün iletinin HTML içindeki hedefini incele. Ekran fotoğrafıyla özgün iletiyi birbirine karıştırma.</p>
<h2>İnceleme adımları</h2>
<ol><li>İleti gövdesindeki marka ile gerçek göndereni ayır. Ekran görüntüsünden okunmayan başlıkları varsayma.</li><li>HTML varsa düğmenin görünen metni ile bağlantının ana bilgisayar adını karşılaştır. Hedefe gitme.</li><li>Kullanıcının yalnız iletiyi açması, bağlantıya gitmesi ve veri girmesi ayrı müdahale gerektirir. Hangi aşamanın doğrulandığını belirt.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Belge paylaşımında hangi servis taklit ediliyor?</h3><details><summary>Cevabı göster</summary><p>OneDrive. Tasarım benzerliği, alan adının bu servise ait olduğunu doğrulamaz.</p></details></section>
<section class="qa"><h3>2. Giriş formu neden önemli?</h3><details><summary>Cevabı göster</summary><p>Örnek kimlik bilgisi toplamayı amaçlıyor. Hata ekranı bilginin alınmadığını kanıtlamaz. Kullanıcı veri girdiyse kimlik müdahalesi başlat.</p></details></section>
<p><a href="/apps/phishing/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/phishingemails2rytmuv">Kaynak · tryhackme.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>TryHackMe　 /　 Guided walkthrough</small>
<p>Record the brand, button target and sign-in page separately. Inspect the original HTML link without opening it. Distinguish message evidence from screenshots.</p>
<h2>Investigation steps</h2>
<ol><li>Separate the advertised brand from the actual sender. Do not infer headers absent from screenshots.</li><li>If HTML is available, compare the button text to its destination host without visiting it.</li><li>Distinguish viewing, visiting and submitting data. Document which stage you confirmed.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Which document service is impersonated?</h3><details><summary>Show answer</summary><p>OneDrive. Visual similarity cannot establish domain ownership.</p></details></section>
<section class="qa"><h3>2. Why is the sign-in form significant?</h3><details><summary>Show answer</summary><p>It is a credential harvesting scenario. An error page cannot rule out collection. Escalate to identity response if data was submitted.</p></details></section>
<p><a href="/en/apps/phishing/">Open related tool ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/phishingemails2rytmuv">Source · tryhackme.com ↗</a></p>
</div>

