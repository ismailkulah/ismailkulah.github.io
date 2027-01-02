# 15 Aralık 2026
Yerel aday sürüm. 25 sayfa derlendi. Astro check, birim testi, mobil bağlantı gezintisi, axe, tema, dil, arama ve Unix dönüşümü geçti. Yerel Chrome Lighthouse ana sayfa performans, erişilebilirlik, iyi uygulamalar ve SEO 100. LCP 0,9 sn. Canlı ölçüm yapılmadı.
GitHub oturumu, Pages ayarları, secret scanning ve uzak CI doğrulanmadı. Hugo içeriği henüz taşınmadı. Profil ve CV eksik. PDF yazdırma tarayıcı üzerinden. Özel panel kapalı. SECURITY.md açık bağımlılık bulgularını listeler. Ücretli işlem yok. Yerel araçlar ve mevcut GitHub Pages kullanıldı.

## 0.2 yerel önizleme
33 sayfa, mobil axe ve beş araç için Chrome kontrolleri geçti. Yeni tema için Lighthouse tekrarlanmadı. GitHub hesabı, Pages workflow, HTTPS ve secret scanning sonradan doğrulandı. Önceki Hugo araçlarından zaman, dosya özeti ve parola işlevleri yeniden yazıldı. Diğer eski HTML dosyaları yeni dağıtıma dahil edilmedi. JSON ve Base64 eklendi. Canlı Hugo sürümü değişmedi.
1.0 adayı. 53 sayfa mobil axe taramasından geçti. 15 araç için örnek testler var. Hugo yayını .github/hugo.yml.disabled konumunda arşivlendi. Platform main üzerinde elle yayınlanır.
1.1 — 55 sayfa. Sentetik MIME, başlık, ek SHA-256, uzak görsel, JSON ve PDF testleri geçti. Başlıklardaki doğrulama sonuçları bağımsız olarak doğrulanmaz. MSG ve arşiv açma desteklenmiyor.
1.2 — 36 araç ve 95 sayfa. 20 örnek, dosya içe aktarma ve dışa aktarma Chrome ile kontrol edildi. İşleme tarayıcıda ve en fazla 2 MB, 20.000 kayıt. Windows Security için JSON gerekir. Dört orta düzey npm bulgusu devam ediyor.
1.3 — 35 araç, 93 sayfa. DFIR girdileri en fazla 32 MiB. Klasik Ethernet IPv4 PCAP ve 1024 baytlık ham MFT desteği sentetik dosyalarla sınandı.
1.4 — 57 araç, 137 sayfa. Windows modülleri ayrıştırılmış UTF-8 dışa aktarımları kullanır. Ham hive ve EVTX ayrıştırılmaz. PCAPNG EPB Ethernet IPv4 ile sınırlı. PE sertifika tablosu güven zincirini doğrulamaz. Sentetik verilerle tarayıcı testleri geçti. Dört orta düzey npm bulgusu sürüyor.
1.5 — 139 sayfa. 23 Windows süreç profili, 518 SIEM ve 459 EDR telemetri kontrolü. Ürün sorguları gerçek müşteri ortamında doğrulanmadı. Sayım yalnızca dışa aktarılmış ham eşleşmeleri işler. Önceki dört orta düzey npm bulgusu devam ediyor.
1.6 — 141 sayfa. 2818 kaynak YAML, 2281 tarayıcı derlemesi. Kurum ortamı test edilmedi. Yerel kasada hesap veya sunucu bulunmaz. Dört orta düzey bağımlılık bulgusu sürüyor.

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
