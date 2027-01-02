---
tr: "4624 ve 4672 · Ayrıcalıklı oturum mu?"
en: "4624 and 4672 · A privileged session?"
tag: "Blue Team"
date: "2027-01-02"
kind: "practice"
---
<div lang="tr" class="study">
<small>Blue Team　 /　 Özgün alıştırma</small>
<p>09:02 DC-01 üzerinde 4624 kaydı, 09:03 DC-02 üzerinde 4672 kaydı var. İkisinde de 0x105 görülüyor. Önce makine adlarını, sonra kullanıcı SID’lerini ve zaman çizelgesini karşılaştır.</p>
<h2>Kanıtı yorumla</h2>
<section class="qa"><h3>1. Bu iki kayıt birleştirilebilir mi?</h3><details><summary>Cevabı göster</summary><p>Hayır. Oturum kimliği makineler arasında benzersiz değildir. DC-02 üzerinde aynı açılış dönemindeki 4624 kaydını ara.</p></details></section>
<section class="qa"><h3>2. Hangi alanlar karşılaştırılır?</h3><details><summary>Cevabı göster</summary><p>4624 TargetLogonId ve 4672 SubjectLogonId. Kullanıcı SID ve zaman bilgisini ayrıca kontrol et.</p></details></section>
<p><a href="/apps/workspace/#identity">İlgili aracı aç ↗</a>　<a rel="noreferrer" href="https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672">Kaynak · learn.microsoft.com ↗</a></p>
</div>
<div lang="en" class="study">
<small>Blue Team　 /　 Original exercise</small>
<p>At 09:02 DC-01 records 4624. At 09:03 DC-02 records 4672. Both show 0x105. Compare hostnames before the user SIDs and timestamps.</p>
<h2>Interpret the evidence</h2>
<section class="qa"><h3>1. Can the two be joined?</h3><details><summary>Show answer</summary><p>No. A logon ID is not globally unique. Look for a 4624 on DC-02 within the same boot period.</p></details></section>
<section class="qa"><h3>2. Which fields form the join?</h3><details><summary>Show answer</summary><p>4624 TargetLogonId and 4672 SubjectLogonId. Verify user SID and event time separately.</p></details></section>
<p><a href="/en/apps/workspace/#identity">Open related tool ↗</a>　<a rel="noreferrer" href="https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672">Source · learn.microsoft.com ↗</a></p>
</div>

