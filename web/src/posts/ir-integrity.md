---
tr: "Delil teslimi · Özet uyuşmazlığını incele"
en: "Evidence transfer · Investigate a digest mismatch"
tag: "Incident Response"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Incident Response　 /　 Özgün alıştırma</small>
<p>Bir analist sıkıştırılmış arşivin, diğeri içinden çıkan EVTX dosyasının SHA-256 özetini vermiş. İlk adımda özet algoritmasıyla birlikte ölçülen nesneyi ve bayt uzunluğunu karşılaştır.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Fark bozulma kanıtı mı?</h3><details><summary>Cevabı göster</summary><p>Hayır. Farklı bayt dizileri ölçüldü. Kaynak ve hedefte aynı nesneyi aynı algoritmayla karşılaştır.</p></details></section>
<section class="qa"><h3>2. Aynı nesne hâlâ eşleşmezse?</h3><details><summary>Cevabı göster</summary><p>Uyuşmazlığı kaydet ve etkilenen kopyayı ayır. Kaynak, aktarım ve okuma hata kayıtlarını incele. Önceki özeti silme.</p></details></section>
<p><a href="/apps/manifest/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt">Kaynak · www.nist.gov ↗</a></p>
</div>
<div lang="en" class="study">
<small>Incident Response　 /　 Original exercise</small>
<p>One analyst hashed an archive, another the extracted EVTX. Compare the object, algorithm and byte length before treating this as a mismatch.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Does the difference show corruption?</h3><details><summary>Show answer</summary><p>No. Different bytes were measured. Compare identical objects with the same algorithm at both ends.</p></details></section>
<section class="qa"><h3>2. What if the same object still differs?</h3><details><summary>Show answer</summary><p>Document the mismatch and separate the affected copy. Inspect source, transfer and read errors. Retain the previous digest.</p></details></section>
<p><a href="/en/apps/manifest/">Open related tool ↗</a>　<a rel="noreferrer" href="https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt">Source · www.nist.gov ↗</a></p>
</div>

