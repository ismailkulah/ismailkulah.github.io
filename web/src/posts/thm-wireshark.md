---
tr: "Wireshark Basics · Yanlış akışı eleme"
en: "Wireshark Basics · Exclude an unrelated stream"
tag: "TryHackMe"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>TryHackMe　 /　 Özgün alıştırma</small>
<p>Örnek alıştırma. İki istemci aynı sunucuya 443 üzerinden bağlanıyor. İlk akış 192.0.2.7, ikincisi 192.0.2.9 kaynaklı. Yalnız ikinci istemciye ait olay raporlanmış.</p>
<h2>İnceleme adımları</h2>
<ol><li>Önce gözlenen istemciyi uç noktalar listesinden doğrula. Gönderilen ve alınan baytları ayır.</li><li>Bir paketi seç ve TCP ayrıntılarındaki akış numarasını not al. Aynı adrese birden fazla bağlantı olabilir.</li><li>Özet satırını paket ağacıyla karşılaştır. Şifreli içerikten görülemeyen dosya adlarını sonuç olarak yazma.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. İki yöndeki trafiği nasıl daraltırsın?</h3><details><summary>Cevabı göster</summary><p>Wireshark görüntü filtresinde ip.addr == 192.0.2.9 kullan. Ardından ilgili TCP akış numarasını doğrula.</p></details></section>
<section class="qa"><h3>2. 443 neyi kanıtlar?</h3><details><summary>Cevabı göster</summary><p>Sadece gözlenen portu. Protokol için el sıkışma ve ayrıştırılmış paket alanlarına bak.</p></details></section>
<p><a href="/apps/workspace/#networklab">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/wiresharkthebasics">Kaynak · tryhackme.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>TryHackMe　 /　 Original exercise</small>
<p>Practice trace. Two clients reach the same server on port 443. Sources are 192.0.2.7 and 192.0.2.9. Only the second is under review.</p>
<h2>Investigation steps</h2>
<ol><li>Verify the observed client in the endpoints list. Separate sent and received bytes.</li><li>Select a packet and note the stream index in TCP details. One endpoint may have multiple connections.</li><li>Compare the summary with the protocol tree. Do not report filenames hidden inside encrypted content.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. How do you narrow both directions?</h3><details><summary>Show answer</summary><p>Apply the display filter ip.addr == 192.0.2.9 and confirm the relevant TCP stream identifier.</p></details></section>
<section class="qa"><h3>2. What does 443 establish?</h3><details><summary>Show answer</summary><p>Only the observed port. Check handshake and decoded protocol fields.</p></details></section>
<p><a href="/en/apps/workspace/#networklab">Open related tool ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/wiresharkthebasics">Source · tryhackme.com ↗</a></p>
</div>

