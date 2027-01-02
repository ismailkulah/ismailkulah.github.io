---
tr: "Kurtarma sonrası yeniden açılan vaka"
en: "Reopening an incident after recovery"
tag: "Incident Response"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Incident Response　 /　 Özgün alıştırma</small>
<p>Geri yüklenen sistemden 03:00’te alarm geldi. Alarmın içindeki olay zamanı önceki gün 23:00. Geri yükleme 01:00’de tamamlandı. Önce alarm zamanı ve olay zamanını ayrıştır.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Yeni alarm tekrar bulaşma kanıtı mı?</h3><details><summary>Cevabı göster</summary><p>Tek başına değil. Gecikmeli alım veya yeniden indeksleme olabilir. Olay kimliği, cihaz ve özgün zaman damgasını karşılaştır.</p></details></section>
<section class="qa"><h3>2. Kapatma kararı için ne gerekir?</h3><details><summary>Cevabı göster</summary><p>Kurtarma sonrası üretilmiş telemetri, düzeltme doğrulaması, iş sahibi onayı ve izleme süresini belgelerle birlikte incele.</p></details></section>
<p><a href="/apps/workspace/#investigation">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://csrc.nist.gov/pubs/sp/800/61/r3/final">Kaynak · csrc.nist.gov ↗</a></p>
</div>
<div lang="en" class="study">
<small>Incident Response　 /　 Original exercise</small>
<p>An alert arrives at 03:00 from a restored host. Its event occurred at 23:00 the day before. Restoration completed at 01:00. Separate alert time from event time.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Does the alert prove reinfection?</h3><details><summary>Show answer</summary><p>No. Late ingestion or reindexing could explain it. Compare record ID, host and source timestamp.</p></details></section>
<section class="qa"><h3>2. What supports a closure decision?</h3><details><summary>Show answer</summary><p>Review fresh post-recovery telemetry, remediation validation, owner acceptance and the monitoring window.</p></details></section>
<p><a href="/en/apps/workspace/#investigation">Open related tool ↗</a>　<a rel="noreferrer" href="https://csrc.nist.gov/pubs/sp/800/61/r3/final">Source · csrc.nist.gov ↗</a></p>
</div>

