# 0.1.0-preview — 2026-12-15
İki dil, temalar, Markdown, RSS, zaman aracı ve yerel testler eklendi.
## 1.0 — 15 araç, katalog araması, eski araç adresleri için yönlendirmeler ve Pages geçişi
## 1.1 — Yerel EML ve başlık incelemesi, ek özetleri, JSON ve yazdırılabilir rapor.
## 1.2 — 2026-12-17
20 SOC ve olay müdahalesi aracı, kategori filtreleri, CSV ve JSON çıktıları eklendi.
## 1.3 — PCAP, PE, MFT ve dizge analizi. Vardiya devri ve liste karşılaştırması kaldırıldı. Zaman ve IOC araçları birleştirildi.
## 1.4 — 22 yeni modül. Windows CSV, Zeek, PCAPNG, PE, Sigma, Sysmon ve çoklu dosya korelasyonu.
## 1.5 — ATT&CK 20.1 · 935 teknik, SigmaHQ kaynak dizini, altı ürün için sorgu taslakları, yerel eşik analizi.
## 1.6 — Sigma Studio, ATT&CK Navigator, KEV, vaka ilişkilendirme ve şifreli dosya dışa aktarımı.

Cloudflare Security DNS · Phishing ve Intel alan adı kontrolü varsayılan olarak kapalı. Seçim başına en fazla 10 ad, ayrı filtre skoru. Test için node tests/reputation.mjs yalnızca resmi test alan adını sorgular.

Vulnerability Intelligence Center · /apps/workspace/#vic · 45 günlük NVD yayını ve tüm KEV kapsamı. Değişen kayıtlar ve EPSS dahil. UTC 03.17, 09.17, 15.17, 21.17. Manuel yayın da yenilemeyi zorunlu tutar. Hata halinde önceki dağıtım korunur. node tests/vic.mjs ile doğrula.

VIC 2.0 · NVD 2002 ve sonraki yıllık dosyalardan 1999 ve sonrası CVE kimlikleri. Güncel pano ayrı. Yayın için bash scripts/refresh.sh ardından npm run build çalıştırılır. public/vic-data üretilir ve depoya eklenmez. JSON, CSV, yazdırma, yerel takip ve üçlü karşılaştırma. Test için node tests/archive.mjs.

SOC Investigation Center · /apps/workspace/#investigation · Olayları tek sekmede incele. Kaynaklar ve UTC çizelgesi ile sezgisel puanlar, eğitim senaryoları ve analist raporları. 3000 olay, 5000 gösterge. Eğitim ve yerel oturum ayrıdır. node tests/investigation.mjs

Malware Analysis Lab · /apps/workspace/#malware · 16 MB statik tarama. PE, dosya türü, entropi, VBA, PDF, JavaScript, YARA-X, SOC ve Intel aktarımı. Test için node tests/malware.mjs. İmza güveni doğrulanmaz. PDF akışları ve VBA p-code kapsam dışıdır.

Network Forensics Pro · /apps/workspace/#networklab · PCAP ve PCAPNG Ethernet IPv4, Zeek, Suricata EVE, JA3/JA4, X.509, DNS, periyodik bağlantı ve aktarım hacmi incelemesi. TCP parçaları birleştirilmez. Test için node tests/network.mjs.

## Detection Engineering 2.0

/apps/workspace/#detection2 altında dört açıklamalı senaryo, yerel Sigma testi, eşik ve istisna karşılaştırması, ATT&CK haritası, altı ürün için sorgu taslakları ve JSON raporu eklendi. Sigma Studio, Detection Lab, Threat Hunting ve Network Forensics üzerinden veri alınabilir. Eşleşmeler SOC Investigation ve Threat Intel'e aktarılabilir. Etiketli ölçümler test kümesine özgüdür. Ürün konsollarında sorgu doğrulaması yapılmadı.

## Windows Event Log Analyzer Pro

/apps/workspace/#winlog altında EVTX, XML, JSON(L) ve CSV analizi, dört rehberli vaka, kanal bazlı Event ID kütüphanesi, oturum korelasyonu, PowerShell blokları, süreç ağacı, SigmaHQ taraması ve ATT&CK etiketleri eklendi. Forensic Lab üzerinden aktarım, SOC Investigation, Threat Intel ve Detection 2.0 bağlantıları bulunur. JSON ve HTML raporları ile yazdırma üzerinden PDF desteklenir. Yerel giriş 32 MB ve 20.000 olayla sınırlıdır. Zamanı eksik olaylar zaman korelasyonuna alınmaz. Desteklenmeyen Sigma kuralları ve işlem sınırları arayüzde belirtilir.

## Active Directory Security Analyzer

/apps/workspace/#identity altında Windows Security kayıtlarında hesap ve grup değişiklikleri, ayrıcalıklı oturumlar, Kerberos ve NTLM için yerel analiz eklendi. Dört rehberli vaka, bağlantılı olaylar, Windows Logs ile çift yönlü aktarım, SOC Investigation, Threat Intel ve filtrelenmiş JSON raporu bulunur. Sonuçlar yüklenen olaylara dayanır. Canlı dizin bağlantısı yoktur. Test bağımlılığı ws 8.23.4 sürümüne güncellendi.

## Beş merkez ve araştırma kütüphanesi

Ana sayfada ve çalışma alanında Analyze, Intelligence, Detection, Forensics ve Utilities grupları kullanılıyor. Windows ve AD tek katalog girişinde, Sigma editörü, gelişmiş test ve kural denemesi Detection altında. Tekrarlanan kartlar ana katalogdan çıkarıldı. Özel ayrıştırıcıların eski bağlantıları korunuyor. UUID ve satır sıklığı araçları kaldırıldı.

ATT&CK Rule Map teknik etiketlerine göre Atomic Red Team test adlarını, Splunk Security Content üretim kurallarını ve SigmaHQ kaynaklarını karşılaştırır. Harita kaynağı komut içermez. Katalog eşleşmeleri çalıştırılmış test sonucu değildir. Mevcut altı saatlik yayın döngüsü yeni dizini de günceller. Ek kaynak kesintisinde son doğrulanan kayıtlı kopya kullanılır.

Blogda 20 yeni iki dilli içerik, 41 açılır yanıt, kaynaklar ve ilgili araç bağlantıları var. Donanım sayfası üç özgün şematik 3B model içerir. WebGL yoksa SVG kullanılır.

## Donanım atlası

Dokuz cihaz için on gerçek fotoğraf, iki dilli bileşen işaretleri, Intel işlemci ön ve arka yüzü, büyütme, sürükleme, tam ekran ve doğrudan cihaz bağlantıları eklendi. Tableau USB ve SATA köprüleri, Sinabis yazma engelleyici ve Logicube Dossier sahadaki örnekleriyle görülebilir. Üç boyutlu eğitim şemaları ayrı bir bölümde isteğe bağlı yüklenir. Fotoğraflar yerelden WebP biçiminde sunulur. Kaynak, fotoğrafçı ve lisans her görünüme bağlıdır. DIFOSE ile OpenText ürün dokümanları ayrıca listelenir.
