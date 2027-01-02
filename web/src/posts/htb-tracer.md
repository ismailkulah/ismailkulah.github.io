---
tr: "Tracer · Prefetch geçmişinden zaman çizelgesi"
en: "Tracer · Build a timeline from Prefetch"
tag: "Hack The Box"
date: "2027-01-02"
kind: "walkthrough"
---
<div lang="tr" class="study">
<small>Hack The Box　 /　 Kaynaklı çözüm notları</small>
<p>Önce klasördeki dosya sayısını belirle. Sonra ilgili çalıştırılabilir dosyanın farklı yol özetlerine sahip kayıtlarını birlikte araştır. Tek dosyanın son değiştirilme zamanı ile içindeki çalıştırma zamanlarını ayır.</p>
<h2>İnceleme adımları</h2>
<ol><li>Prefetch dizinini kaynak yoluyla listele. Aynı program için farklı yol özetlerini ayır.</li><li>İlgili kayıtlardaki son çalıştırma alanlarını ayrı satırlara aç. Boş alanları zaman olarak sayma.</li><li>Aday zaman çevresindeki servis olaylarıyla karşılaştır. Programın varlığından kullanıcı kimliği çıkarma.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. İlk envanter kaç Prefetch dosyası içeriyor?</h3><details><summary>Cevabı göster</summary><p>243. Bu değer incelenen klasördeki dosya adedidir. Her program yalnızca bir kez çalıştı anlamına gelmez.</p></details></section>
<section class="qa"><h3>2. Beşinci en son olayı nasıl seçersin?</h3><details><summary>Cevabı göster</summary><p>İlgili kayıtların iç zamanlarını UTC’ye çevirip en yeniden eskiye sırala. Tekrarlı kopyaları ayır ve beşinci zamanı olay günlüğüyle karşılaştır.</p></details></section>
<p><a href="/apps/prefetch/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://0xdf.gitlab.io/2024/07/23/htb-sherlock-tracer.html">Kaynak · 0xdf.gitlab.io ↗</a></p>
</div>
<div lang="en" class="study">
<small>Hack The Box　 /　 Guided walkthrough</small>
<p>Count the supplied files. Group entries for the same executable across path hashes. Separate filesystem modification times from the execution times inside each record.</p>
<h2>Investigation steps</h2>
<ol><li>Inventory the Prefetch directory with source paths. Keep distinct executable path hashes separate.</li><li>Expand recorded launch times into individual rows. Ignore empty slots.</li><li>Compare nearby service events. Do not infer user identity from the presence of a binary.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. How many Prefetch files are in the initial inventory?</h3><details><summary>Show answer</summary><p>243. This counts files rather than individual launches.</p></details></section>
<section class="qa"><h3>2. How do you choose the fifth most recent run?</h3><details><summary>Show answer</summary><p>Order embedded timestamps newest first in UTC, remove duplicate copies and check the fifth timestamp against event logs.</p></details></section>
<p><a href="/en/apps/prefetch/">Open related tool ↗</a>　<a rel="noreferrer" href="https://0xdf.gitlab.io/2024/07/23/htb-sherlock-tracer.html">Source · 0xdf.gitlab.io ↗</a></p>
</div>

