---
tr: "E-posta · Görünen ad ve cevap adresi"
en: "Email · Display name versus reply address"
tag: "Blue Team"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Blue Team　 /　 Özgün alıştırma</small>
<p>Örnek iletide görünen ad Finans, From alanı billing@example.org ve Reply-To alanı desk@example.net. Yanıt vermeden iletinin özgün başlığını sakla. Alan adlarını şirketin onaylı tedarikçi listesiyle karşılaştır.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Yanıt hangi adrese yönlenir?</h3><details><summary>Cevabı göster</summary><p>İstemci Reply-To değerini kullanırsa desk@example.net adresine. Sadece görünen adı incelemek bu farkı kaçırır.</p></details></section>
<section class="qa"><h3>2. Fark doğrudan ihlal anlamına gelir mi?</h3><details><summary>Cevabı göster</summary><p>Hayır. Destek sistemleri ayrı yanıt adresleri kullanabilir. Tedarikçiyi bilinen bir kanaldan doğrula.</p></details></section>
<p><a href="/apps/phishing/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/phishingemails2rytmuv">Kaynak · tryhackme.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>Blue Team　 /　 Original exercise</small>
<p>Example message shows Finance, From billing@example.org and Reply-To desk@example.net. Preserve original headers before replying. Check both domains against approved suppliers.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Where does a reply go?</h3><details><summary>Show answer</summary><p>To desk@example.net if the client honors Reply-To. The display name hides the difference.</p></details></section>
<section class="qa"><h3>2. Does a mismatch prove compromise?</h3><details><summary>Show answer</summary><p>No. Help desks can use separate reply domains. Verify the vendor via a known channel.</p></details></section>
<p><a href="/en/apps/phishing/">Open related tool ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/phishingemails2rytmuv">Source · tryhackme.com ↗</a></p>
</div>

