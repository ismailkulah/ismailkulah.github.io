---
tr: "Windows Forensics 1 · Doğru hive dosyasını seç"
en: "Windows Forensics 1 · Choose the right hive"
tag: "TryHackMe"
date: "2027-01-02"
kind: "walkthrough"
---
<div lang="tr" class="study">
<small>TryHackMe　 /　 Kaynaklı çözüm notları</small>
<p>Makine ayarlarıyla kullanıcıya ait izleri iki ayrı listeye yaz. Çevrimdışı kopyada önce profil dizinini ve kullanıcı SID’sini eşleştir. Ardından kullanıcı dosyasını doğru profil altında aç.</p>
<h2>İnceleme adımları</h2>
<ol><li>Disk kopyasındaki Windows/System32/config ile profil dizinlerini ayır. İşlem günlüklerini hive dosyalarıyla birlikte koru.</li><li>Makine ayarı sorulduğunda SYSTEM veya SOFTWARE, kullanıcı tercihi için ilgili profil dosyasını incele.</li><li>Bulguyla birlikte tam anahtar yolunu ve değer adını yaz. Anahtarın son değişikliği tek tek tüm değerleri tarihlemez.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. HKEY_LOCAL_MACHINE için kullanılan kısa ad ne?</h3><details><summary>Cevabı göster</summary><p>HKLM. Bu ad makine kapsamını ifade eder. Tek bir fiziksel dosyaya karşılık gelmez.</p></details></section>
<section class="qa"><h3>2. HKCU için hangi dosya başlangıç noktasıdır?</h3><details><summary>Cevabı göster</summary><p>İlgili profil dizinindeki NTUSER.DAT. Başka profilin dosyası benzer anahtarlar içerebilir, profil yolunu kanıta ekle.</p></details></section>
<section class="qa"><h3>3. Uygulama uyumluluk izlerini nerede ararsın?</h3><details><summary>Cevabı göster</summary><p>Windows altındaki AppCompat/Programs/Amcache.hve dosyasında. Varlığını tek başına yürütme kanıtı kabul etme.</p></details></section>
<p><a href="/apps/registry/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/windowsforensics1">Kaynak · tryhackme.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>TryHackMe　 /　 Guided walkthrough</small>
<p>Separate host settings from user artifacts. In an offline image map the profile path to its SID, then load the corresponding user file.</p>
<h2>Investigation steps</h2>
<ol><li>Separate Windows/System32/config from profile folders. Preserve transaction logs with hives.</li><li>For host settings inspect SYSTEM or SOFTWARE. For user preferences examine the relevant profile.</li><li>Record full key path and value name. A key modification time does not date every value independently.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. What abbreviates HKEY_LOCAL_MACHINE?</h3><details><summary>Show answer</summary><p>HKLM. It is a machine scope containing several hives.</p></details></section>
<section class="qa"><h3>2. What is the starting file for HKCU?</h3><details><summary>Show answer</summary><p>NTUSER.DAT from the relevant user profile. Include the profile path in your evidence.</p></details></section>
<section class="qa"><h3>3. Where would you look for application compatibility artifacts?</h3><details><summary>Show answer</summary><p>AppCompat/Programs/Amcache.hve under Windows. An entry alone does not establish execution.</p></details></section>
<p><a href="/en/apps/registry/">Open related tool ↗</a>　<a rel="noreferrer" href="https://tryhackme.com/room/windowsforensics1">Source · tryhackme.com ↗</a></p>
</div>

