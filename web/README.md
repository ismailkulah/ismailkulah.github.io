# İsmail Külah
Node 24 ve npm ile web dizininde `npm ci`, ardından `npm run dev` çalıştırın. Üretim önizlemesi için `npm run build` ve `npm run preview -- --host 127.0.0.1` kullanın. Profil alanları src/data.ts içinde. Yeni yazılar için src/posts/utc.md yapısını izleyin.
## Tespit dizini
MITRE ATT&CK 20.1 Enterprise, Mobile ve ICS STIX dosyaları reports/intel altında enterprise.json, mobile.json ve ics.json olarak beklenir. SigmaHQ/sigma deposunun 9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072 sürümünü reports/intel/sigma altında kullanın. node scripts/index-detections.mjs ile dizini yeniden üretin. Kaynaklar MITRE ATT&CK ve SigmaHQ DRL 1.1. Ürün taslakları bağımsızdır, Sigma çevirisi değildir.
