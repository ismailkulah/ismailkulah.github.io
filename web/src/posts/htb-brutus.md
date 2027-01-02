---
tr: "Brutus · SSH kabulü ile oturum başlangıcını ayır"
en: "Brutus · Separate SSH acceptance from a session"
tag: "Hack The Box"
date: "2027-01-02"
kind: "walkthrough"
---
<div lang="tr" class="study">
<small>Hack The Box　 /　 Kaynaklı çözüm notları</small>
<p>auth.log içinde aynı sshd sürecinin kabul ve PAM satırlarını yan yana koy. Ardından wtmp ile etkileşimli oturumun açılışını bağımsız olarak kontrol et. Zaman dilimlerini eşitlemeden saniyeleri karşılaştırma.</p>
<h2>İnceleme adımları</h2>
<ol><li>Arşivdeki auth.log ile wtmp dosyalarının özetini kaydet. Çalışma kopyası kullan.</li><li>Kabul satırındaki kaynak, hesap ve süreç numarasını al. Aynı süreçte PAM oturum kaydını bul.</li><li>wtmp kaydında aynı kullanıcı ve uzak adresi ara. Başarı zamanı ile etkileşimli oturum başlangıcını ayrı sütunlara yaz.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. İncelenen başarılı kabul hangi kullanıcıya ait?</h3><details><summary>Cevabı göster</summary><p>root. Kabul satırındaki kullanıcı adını esas al. Yanındaki başarısız denemeler başka hesapları da içeriyor.</p></details></section>
<section class="qa"><h3>2. Kabul kaydını hangi iki değerle tekrar bulursun?</h3><details><summary>Cevabı göster</summary><p>6 Mart 06:19:54 ve sshd PID 1465. Bu, kimlik doğrulama zamanı. Etkileşimli oturumun başlangıcı için wtmp kaydını ayrıca raporla.</p></details></section>
<p><a href="/apps/ssh-log/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://0xdf.gitlab.io/2024/04/09/htb-sherlock-brutus.html">Kaynak · 0xdf.gitlab.io ↗</a></p>
</div>
<div lang="en" class="study">
<small>Hack The Box　 /　 Guided walkthrough</small>
<p>Pair the acceptance and PAM lines for the same sshd process in auth.log. Independently check the interactive session in wtmp. Normalize clocks before comparing seconds.</p>
<h2>Investigation steps</h2>
<ol><li>Hash auth.log and wtmp from the archive. Work on copies.</li><li>Record source, account and process ID from acceptance. Find the PAM session for that process.</li><li>Locate the same account and remote address in wtmp. Keep acceptance and interactive start in separate columns.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Which account passed authentication?</h3><details><summary>Show answer</summary><p>root. Use the accepted record. Adjacent failed attempts also name other accounts.</p></details></section>
<section class="qa"><h3>2. Which two values identify the acceptance record?</h3><details><summary>Show answer</summary><p>March 6 at 06:19:54 and sshd PID 1465. Report the separate interactive session time from wtmp.</p></details></section>
<p><a href="/en/apps/ssh-log/">Open related tool ↗</a>　<a rel="noreferrer" href="https://0xdf.gitlab.io/2024/04/09/htb-sherlock-brutus.html">Source · 0xdf.gitlab.io ↗</a></p>
</div>

