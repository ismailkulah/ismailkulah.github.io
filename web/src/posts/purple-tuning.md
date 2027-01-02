---
tr: "İstisna sonrası kaybolan sinyal"
en: "Lost signals after tuning"
tag: "Purple Team"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Purple Team　 /　 Özgün alıştırma</small>
<p>Örnek veri üç zararlı ve iki normal olay içeriyor. İlk denemede iki zararlı ve bir normal olay tetikleniyor. Bir istisna eklemeden önce bu dağılımı sakla.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Başlangıç kesinliği ve duyarlılığı ne?</h3><details><summary>Cevabı göster</summary><p>Kesinlik 2/3, duyarlılık 2/3. Bir yanlış alarm ve bir kaçan olay var.</p></details></section>
<section class="qa"><h3>2. İstisna bir normal ve bir zararlı eşleşmeyi elerse ne olur?</h3><details><summary>Cevabı göster</summary><p>Kesinlik yüzde 100 olur ama duyarlılık 1/3’e düşer. Kuralın koruması zayıflar. İstisnayı daralt ve iki sınıfla tekrar sına.</p></details></section>
<p><a href="/apps/workspace/#detection2">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://attack.mitre.org/detectionstrategies/">Kaynak · attack.mitre.org ↗</a></p>
</div>
<div lang="en" class="study">
<small>Purple Team　 /　 Original exercise</small>
<p>There are three malicious and two benign events. Initially two malicious and one benign event trigger. Record the distribution before adding an exclusion.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. What are the initial precision and recall?</h3><details><summary>Show answer</summary><p>Both are 2/3. There is one false alert and one missed positive.</p></details></section>
<section class="qa"><h3>2. What if an exclusion removes one hit from each class?</h3><details><summary>Show answer</summary><p>Precision reaches 100% but recall falls to 1/3. Narrow the exclusion and retest both classes.</p></details></section>
<p><a href="/en/apps/workspace/#detection2">Open related tool ↗</a>　<a rel="noreferrer" href="https://attack.mitre.org/detectionstrategies/">Source · attack.mitre.org ↗</a></p>
</div>

