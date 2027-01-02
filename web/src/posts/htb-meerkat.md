---
tr: "Meerkat · Web alarmından ürün kimliğine"
en: "Meerkat · From an alert to a product"
tag: "Hack The Box"
date: "2027-01-02"
kind: "walkthrough"
---
<div lang="tr" class="study">
<small>Hack The Box　 /　 Kaynaklı çözüm notları</small>
<p>Suricata zamanını ve bağlantı çiftini PCAP üzerinde bul. Aynı akışta oturum sayfasını, uygulama adını ve HTTP yanıtlarını karşılaştır. Alarm başlığını tek başına ürün kanıtı sayma.</p>
<h2>İnceleme adımları</h2>
<ol><li>Suricata alarmının UTC zamanı, kaynak, hedef ve portlarını not et. PCAP saat gösterimini UTC yap.</li><li>Konuşmayı daraltıp HTTP istek ve yanıt çiftlerini sırala. Ürünle ilişkilendirdiğin çerçeve numarasını sakla.</li><li>Sürüm çıkarılamadıysa bunu açıkça yaz. CVE bilgisini yalnızca araştırma ipucu olarak kullan.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. İncelenen iş süreci uygulaması hangisi?</h3><details><summary>Cevabı göster</summary><p>Bonita BPM. Web uygulamasıyla ilişkili yolları ve yanıt içeriğini birlikte kontrol et.</p></details></section>
<section class="qa"><h3>2. Hangi zafiyet kaydıyla karşılaştırılır?</h3><details><summary>Cevabı göster</summary><p>CVE-2022-25237. Ürün sürümünü etkilenen sürümlerle karşılaştır. Eşleşme, tek başına başarılı ihlal kanıtı değildir.</p></details></section>
<p><a href="/apps/workspace/#networklab">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://stumblesec.com/posts/hackthebox-meerkat-sherlock-walkthrough/">Kaynak · stumblesec.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>Hack The Box　 /　 Guided walkthrough</small>
<p>Locate the Suricata timestamp and endpoints in the PCAP. Compare the login page, application identity and responses in that stream. Do not rely on the alert title alone.</p>
<h2>Investigation steps</h2>
<ol><li>Record UTC time, endpoints and ports from the Suricata alert. Display PCAP times in UTC.</li><li>Narrow the conversation and pair HTTP requests with responses. Keep the frame identifying the product.</li><li>If the version is unavailable, record that gap. Treat the CVE as a lead.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Which business process application appears?</h3><details><summary>Show answer</summary><p>Bonita BPM. Corroborate application paths with response content.</p></details></section>
<section class="qa"><h3>2. Which vulnerability record is relevant?</h3><details><summary>Show answer</summary><p>CVE-2022-25237. Compare the installed version to affected releases before concluding anything about compromise.</p></details></section>
<p><a href="/en/apps/workspace/#networklab">Open related tool ↗</a>　<a rel="noreferrer" href="https://stumblesec.com/posts/hackthebox-meerkat-sherlock-walkthrough/">Source · stumblesec.com ↗</a></p>
</div>

