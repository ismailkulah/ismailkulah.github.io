---
tr: "Bulguyu kanıtla, hassas veriyi koru"
en: "Demonstrate a finding while protecting data"
tag: "Red Team"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Red Team　 /　 Özgün alıştırma</small>
<p>Bir değerlendirme ekran görüntüsünde oturum bilgileri ve çalışan e-postaları var. Orijinal kanıtı erişimi kısıtlı alanda tut. Dağıtım kopyasında bulguyu açıklamak için gerekli en az bilgiyi bırak.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Neleri maskelemelisin?</h3><details><summary>Cevabı göster</summary><p>Oturum değerleri, gereksiz kişisel alanlar ve müşteri tanımlayıcıları. Otomatik maskelemeden sonra görsel ve metin katmanlarını ayrıca kontrol et.</p></details></section>
<section class="qa"><h3>2. Bulguyu nasıl izlenebilir tutarsın?</h3><details><summary>Cevabı göster</summary><p>Kanıt referansı, UTC zamanı, gözlenen etki ve doğrulama ölçütünü yaz. Yetkili inceleyen referansla özgün kayda dönebilmeli.</p></details></section>
<p><a href="/apps/redact/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://csrc.nist.gov/pubs/sp/800/115/final">Kaynak · csrc.nist.gov ↗</a></p>
</div>
<div lang="en" class="study">
<small>Red Team　 /　 Original exercise</small>
<p>An assessment screenshot contains session data and employee emails. Restrict the original evidence. Retain only the details needed to explain the finding in a distribution copy.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. What should be redacted?</h3><details><summary>Show answer</summary><p>Session values, unnecessary personal fields and customer identifiers. Inspect image and text layers after automated redaction.</p></details></section>
<section class="qa"><h3>2. How do you retain traceability?</h3><details><summary>Show answer</summary><p>Document evidence ID, UTC time, observed impact and verification criteria. Authorized reviewers should be able to retrieve the original.</p></details></section>
<p><a href="/en/apps/redact/">Open related tool ↗</a>　<a rel="noreferrer" href="https://csrc.nist.gov/pubs/sp/800/115/final">Source · csrc.nist.gov ↗</a></p>
</div>

