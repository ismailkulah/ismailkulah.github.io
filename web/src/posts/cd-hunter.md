---
tr: "Hunter · DHCP ile cihaz kimliğini doğrulama"
en: "Hunter · Reconstruct DHCP identity"
tag: "CyberDefenders"
date: "2027-01-02"
kind: "walkthrough"
---
<div lang="tr" class="study">
<small>CyberDefenders　 /　 Kaynaklı çözüm notları</small>
<p>Önce SYSTEM içindeki Select değerinden kullanılan ControlSet’i belirle. Ağ bağdaştırıcılarını ayrı incele. Her bağdaştırıcı için adres, kira zamanı ve kaynağın tam yolunu bir satıra kaydet.</p>
<h2>İnceleme adımları</h2>
<ol><li>Sistem kopyasında Select altındaki Current değeri 2 ise ControlSet002 ile başla. Örnek yolu körü körüne kullanma.</li><li>Services/Tcpip/Parameters/Interfaces altında her arayüz için GUID, adres ve kira zamanını çıkar.</li><li>Sanal ve fiziksel bağdaştırıcıları ayır. Kira aralığının olay zamanını kapsayıp kapsamadığını kontrol et.</li></ol>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Cihaz adı hangi hive içinde aranır?</h3><details><summary>Cevabı göster</summary><p>SYSTEM. Aktif ControlSet altındaki Control/ComputerName/ComputerName kaydını kontrol et.</p></details></section>
<section class="qa"><h3>2. Dinamik IP ve başlangıç zamanı hangi iki alanla eşleştirilir?</h3><details><summary>Cevabı göster</summary><p>DhcpIPAddress ve LeaseObtainedTime. Aynı arayüz anahtarından al. Zamanı UTC’ye dönüştürüp DHCP sunucusuyla doğrula.</p></details></section>
<p><a href="/apps/registry/">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://sutharnisarg.medium.com/cyberdefenders-write-up-hunter-f8eaa8169d9c">Kaynak · sutharnisarg.medium.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>CyberDefenders　 /　 Guided walkthrough</small>
<p>Identify the active ControlSet using Select in SYSTEM. Review adapters separately and record address, lease time and full source path per interface.</p>
<h2>Investigation steps</h2>
<ol><li>If Current under Select equals 2, begin with ControlSet002. Verify the active set first.</li><li>Under Services/Tcpip/Parameters/Interfaces record GUID, address and lease timestamp per interface.</li><li>Separate physical and virtual adapters. Check whether the lease spans the incident time.</li></ol>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Which hive contains the computer name?</h3><details><summary>Show answer</summary><p>SYSTEM. Check Control/ComputerName/ComputerName under the relevant ControlSet.</p></details></section>
<section class="qa"><h3>2. Which fields pair the dynamic IP with lease start?</h3><details><summary>Show answer</summary><p>DhcpIPAddress and LeaseObtainedTime from the same interface key. Normalize to UTC and corroborate with the DHCP server.</p></details></section>
<p><a href="/en/apps/registry/">Open related tool ↗</a>　<a rel="noreferrer" href="https://sutharnisarg.medium.com/cyberdefenders-write-up-hunter-f8eaa8169d9c">Source · sutharnisarg.medium.com ↗</a></p>
</div>

