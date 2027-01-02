---
tr: "PacketDetective · Paket zamanını doğru oku"
en: "PacketDetective · Read packet time correctly"
tag: "CyberDefenders"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>CyberDefenders　 /　 Özgün alıştırma</small>
<p>Örnek alıştırma. Bir kayıtta ilk çerçeve 09:00:00.250 UTC, son çerçeve 09:00:04.875 UTC. Başlangıç ve bitişi tüm kayıttan al. Sonra konuşma filtresinin süreyi nasıl değiştirdiğini kontrol et.</p>
<h2>İnceleme adımları</h2>
<ol><li>Önce görüntü filtresini temizle. Yakalama özelliklerinden başlangıç, bitiş ve paket sayısını kaydet.</li><li>Hedef konuşmaya ait ilk ve son paketin numaralarını yaz. Zamanları aynı hassasiyette göster.</li><li>İki zaman farkını ayrı hesapla. Yakalama başında zaten açık bir bağlantı varsa gerçek başlangıç bilinmiyor olabilir.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Örnekte kaydın toplam süresi ne?</h3><details><summary>Cevabı göster</summary><p>4,625 saniye. Çerçeve numaraları arasındaki fark süreyi vermez.</p></details></section>
<section class="qa"><h3>2. Filtre sonrası ilk paket 09:00:03.000 ise hangi süreyi raporlarsın?</h3><details><summary>Cevabı göster</summary><p>Son paket değişmediyse filtreli aralık 1,875 saniyedir. Rapora aralıkla birlikte filtreyi de ekle.</p></details></section>
<p><a href="/apps/workspace/#networklab">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://cyberdefenders.org/walkthroughs/packetdetective/">Kaynak · cyberdefenders.org ↗</a></p>
</div>
<div lang="en" class="study">
<small>CyberDefenders　 /　 Original exercise</small>
<p>Practice trace. The first frame is at 09:00:00.250 UTC and last at 09:00:04.875 UTC. Measure the full trace before comparing it to a filtered conversation.</p>
<h2>Investigation steps</h2>
<ol><li>Clear display filters. Record capture start, end and frame count from capture properties.</li><li>Record the first and last frame numbers for the conversation. Use equal time precision.</li><li>Calculate each span separately. A connection already open at capture start may have an unknown start time.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. How long is the example capture?</h3><details><summary>Show answer</summary><p>4.625 seconds. Frame number differences do not measure duration.</p></details></section>
<section class="qa"><h3>2. What if the first visible packet is now at 09:00:03.000?</h3><details><summary>Show answer</summary><p>If the final packet is unchanged the visible span is 1.875 seconds. Include the display filter in your report.</p></details></section>
<p><a href="/en/apps/workspace/#networklab">Open related tool ↗</a>　<a rel="noreferrer" href="https://cyberdefenders.org/walkthroughs/packetdetective/">Source · cyberdefenders.org ↗</a></p>
</div>

