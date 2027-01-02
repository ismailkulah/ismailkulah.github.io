---
tr: "Kapsam boşluğu · Eksik kayıt mı, eksik kural mı?"
en: "Coverage gaps · Missing logs or missing rules?"
tag: "Purple Team"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Purple Team　 /　 Özgün alıştırma</small>
<p>İki sunucuda aynı kural etkin. A sunucusundaki 100 süreç kaydının 96’sında komut satırı var. B sunucusunda bu alan tüm kayıtlarda boş. Kuralları karşılaştırmadan önce alan doluluğunu ölç.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. B için sıfır alarmı nasıl yorumlarsın?</h3><details><summary>Cevabı göster</summary><p>Gerekli alan boşsa komut satırına bağlı bir koşul değerlendirilemez. Önce toplama ve ayrıştırma zincirini kontrol et.</p></details></section>
<section class="qa"><h3>2. A için yüzde 96 tespit oranı diyebilir misin?</h3><details><summary>Cevabı göster</summary><p>Hayır. Yüzde 96 alan doluluğudur. Tespit oranı için etiketli örnekler gerekir.</p></details></section>
<p><a href="/apps/detection/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://attack.mitre.org/datasources/">Kaynak · attack.mitre.org ↗</a></p>
</div>
<div lang="en" class="study">
<small>Purple Team　 /　 Original exercise</small>
<p>The same rule runs on two servers. On A, 96 of 100 process records contain command lines. On B, every command line is blank. Check field population before comparing rules.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. What do zero alerts on B imply?</h3><details><summary>Show answer</summary><p>A command-line condition lacks required input. Inspect ingestion and parsing first.</p></details></section>
<section class="qa"><h3>2. Is 96% a detection rate on A?</h3><details><summary>Show answer</summary><p>No. It measures field completeness. Detection rates require labelled examples.</p></details></section>
<p><a href="/en/apps/detection/">Open related tool ↗</a>　<a rel="noreferrer" href="https://attack.mitre.org/datasources/">Source · attack.mitre.org ↗</a></p>
</div>

