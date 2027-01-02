---
tr: "Logjammer · Defender sayıları neden tutmuyor?"
en: "Logjammer · Why Defender counts differ"
tag: "Hack The Box"
date: "2027-01-02"
kind: "walkthrough"
---
<div lang="tr" class="study">
<small>Hack The Box　 /　 Kaynaklı çözüm notları</small>
<p>Yayımlanan çözümdeki kanal bazlı olay sayılarını yeniden yorumla. Önce Defender günlüğünde olay türlerini ayır. Ardından tekil tehdit kimliği, dosya yolu ve zaman üzerinden aksiyonların hangi tespitlere ait olduğunu araştır.</p>
<h2>İnceleme adımları</h2>
<ol><li>Her EVTX’i kanal adıyla ayır. Security ve Defender toplamlarını aynı sayaca koyma.</li><li>Defender kayıtlarını EventID ile grupla. Tek bir tehdit kimliğine inerek tespit ve aksiyon zamanlarını sırala.</li><li>Aksiyon sonucunu ve hata kodunu kontrol et. Yalnızca olayın oluşması temizliğin başarılı olduğunu göstermez.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. 1116 ve 1117 sayıları kaç?</h3><details><summary>Cevabı göster</summary><p>Sırasıyla 139 ve 71. Farkı doğrudan müdahale edilmemiş tehdit sayısı olarak raporlama. Aynı tehdit birden çok olay üretebilir.</p></details></section>
<section class="qa"><h3>2. Betik içeriği için hangi kanala dönersin?</h3><details><summary>Cevabı göster</summary><p>PowerShell Operational içinde 4104. Örnekte 381 kayıt bulunuyor. Parçaları ScriptBlockId ve sıra numarasıyla birleştir.</p></details></section>
<p><a href="/apps/workspace/#winlog">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://0xdf.gitlab.io/2024/05/16/htb-sherlock-logjammer.html">Kaynak · 0xdf.gitlab.io ↗</a></p>
</div>
<div lang="en" class="study">
<small>Hack The Box　 /　 Guided walkthrough</small>
<p>Review the published counts by channel. Separate Defender event types, then join actions to detections by threat identifier, file path and time.</p>
<h2>Investigation steps</h2>
<ol><li>Partition EVTX files by channel. Keep Security and Defender totals separate.</li><li>Group Defender events by ID. Select one threat ID and order detection and action timestamps.</li><li>Inspect action outcome and error code. The presence of an event alone does not establish remediation.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. How many 1116 and 1117 records appear?</h3><details><summary>Show answer</summary><p>139 and 71 respectively. The difference is not an untreated threat count. One threat may yield multiple events.</p></details></section>
<section class="qa"><h3>2. Where would you review script content?</h3><details><summary>Show answer</summary><p>PowerShell Operational, event 4104. The example has 381 records. Join fragments by ScriptBlockId and sequence.</p></details></section>
<p><a href="/en/apps/workspace/#winlog">Open related tool ↗</a>　<a rel="noreferrer" href="https://0xdf.gitlab.io/2024/05/16/htb-sherlock-logjammer.html">Source · 0xdf.gitlab.io ↗</a></p>
</div>

