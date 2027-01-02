---
tr: "Olay sırası · Saat farkı mı, gecikme mi?"
en: "Incident sequence · Offset or delay?"
tag: "Incident Response"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Incident Response　 /　 Özgün alıştırma</small>
<p>Posta ağ geçidi 12:05:00 +03:00, uç nokta 09:04:57 UTC, SIEM alım zamanı 09:07:00 UTC. Kaynak saatlerini değiştirmeden ayrı bir UTC sütunu oluştur.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Görünen ilk olay hangisi?</h3><details><summary>Cevabı göster</summary><p>Uç nokta 09:04:57. Ağ geçidi UTC karşılığı 09:05:00. Aradaki üç saniyeyi yorumlamadan önce saat sapmasını araştır.</p></details></section>
<section class="qa"><h3>2. SIEM zamanı neyi anlatır?</h3><details><summary>Cevabı göster</summary><p>Verinin alındığı zamanı. Ağ geçidi olayının alımıysa iki dakika gecikme vardır. Olay oluşma sütununu bununla değiştirme.</p></details></section>
<p><a href="/apps/superline/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://csrc.nist.gov/pubs/sp/800/61/r3/final">Kaynak · csrc.nist.gov ↗</a></p>
</div>
<div lang="en" class="study">
<small>Incident Response　 /　 Original exercise</small>
<p>The mail gateway shows 12:05:00 +03:00, the endpoint 09:04:57 UTC and SIEM ingestion 09:07:00 UTC. Preserve original times and add a UTC column.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Which appears first?</h3><details><summary>Show answer</summary><p>The endpoint at 09:04:57. The gateway converts to 09:05:00 UTC. Investigate clock skew before interpreting three seconds.</p></details></section>
<section class="qa"><h3>2. What does SIEM time mean?</h3><details><summary>Show answer</summary><p>Ingestion time. If it refers to the gateway event the delay is two minutes. Keep occurrence time separate.</p></details></section>
<p><a href="/en/apps/superline/">Open related tool ↗</a>　<a rel="noreferrer" href="https://csrc.nist.gov/pubs/sp/800/61/r3/final">Source · csrc.nist.gov ↗</a></p>
</div>

