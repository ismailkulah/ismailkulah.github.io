---
tr: "ATT&CK etiketi ve gerçek tespit kapsamı"
en: "ATT&CK tags versus measured detection"
tag: "Purple Team"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Purple Team　 /　 Özgün alıştırma</small>
<p>T1059.001 için bir Atomic test adı, bir Sigma kuralı ve bir Splunk analitiği görüyorsun. İlk olarak kuralın beklediği olay kaynağını belirle. Elindeki örnek kaydı bu alanlarla yan yana yaz.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Aynı teknik ID yeterli mi?</h3><details><summary>Cevabı göster</summary><p>Hayır. Bir kural süreç komut satırı, diğeri PowerShell betik bloğu bekleyebilir. İlgili olaylar farklıdır.</p></details></section>
<section class="qa"><h3>2. İncelemeyi nasıl tamamlarsın?</h3><details><summary>Cevabı göster</summary><p>Kural sürümünü, olumlu ve olumsuz örneği, beklenen sayıyı ve ölçülen sonucu kaydet. Veri eksikse sonucu doğrulanamadı olarak tut.</p></details></section>
<p><a href="/apps/detection/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://attackrulemap.com/">Kaynak · attackrulemap.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>Purple Team　 /　 Original exercise</small>
<p>A test name, Sigma rule and Splunk analytic share T1059.001. Identify the required event source and compare the fields to a sample record.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Is the shared ID sufficient?</h3><details><summary>Show answer</summary><p>No. A process command line and a PowerShell script block are distinct inputs.</p></details></section>
<section class="qa"><h3>2. How do you complete the review?</h3><details><summary>Show answer</summary><p>Record rule version, positive and negative samples, expected count and measured result. Mark missing data as unverified.</p></details></section>
<p><a href="/en/apps/detection/">Open related tool ↗</a>　<a rel="noreferrer" href="https://attackrulemap.com/">Source · attackrulemap.com ↗</a></p>
</div>

