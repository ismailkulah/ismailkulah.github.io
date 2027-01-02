---
tr: "Sysmon · DNS sorgusundan ağ bağlantısına"
en: "Sysmon · From DNS to network activity"
tag: "Blue Team"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Blue Team　 /　 Özgün alıştırma</small>
<p>Aynı cihazda PID 512 iki kez kullanılmış. İlk süreç dns.example sorgusunu üretmiş. İkinci süreç bir bağlantı açmış. PID ile gruplamadan önce ProcessGuid alanını kontrol et.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Hangi olaylar gerekli?</h3><details><summary>Cevabı göster</summary><p>1 süreç oluşturmayı, 22 DNS sorgusunu, 3 ağ bağlantısını gösterir. Her birinin toplanıp toplanmadığını doğrula.</p></details></section>
<section class="qa"><h3>2. GUID değerleri farklıysa sonuç ne?</h3><details><summary>Cevabı göster</summary><p>Bu iki olayı tek bir süreç zinciri olarak sunma. Süreç başlangıçlarını ayrı göster ve üst süreç bağlarını incele.</p></details></section>
<p><a href="/apps/workspace/#winlog">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon">Kaynak · learn.microsoft.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>Blue Team　 /　 Original exercise</small>
<p>A host reused PID 512. One process queried dns.example and another opened a connection. Check ProcessGuid before grouping by PID.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Which events matter?</h3><details><summary>Show answer</summary><p>1 covers process creation, 22 DNS queries and 3 network connections. Verify collection for each.</p></details></section>
<section class="qa"><h3>2. What if the GUIDs differ?</h3><details><summary>Show answer</summary><p>Keep the launches separate and investigate parent relationships before claiming a shared process chain.</p></details></section>
<p><a href="/en/apps/workspace/#winlog">Open related tool ↗</a>　<a rel="noreferrer" href="https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon">Source · learn.microsoft.com ↗</a></p>
</div>

