# Katkı Rehberi

AlperDroid'e katkıda bulunmak istediğin için teşekkürler! 🛡️

## Temel ilkeler

1. **Sıfır bağımlılık.** Yalnızca Python 3.8+ standart kütüphanesi. Termux'ta `pip install` gerektirmeden çalışmalı.
2. **Yalnızca savunma.** Exploit, saldırı, şifre kırma veya izinsiz erişim özelliği kabul edilmez.
3. **Türkçe.** Kod içi adlar, yorumlar, CLI metinleri ve raporlar Türkçe yazılır.
4. **Her bulgu eksiksiz olmalı:** seviye (KRİTİK/YÜKSEK/ORTA/DÜŞÜK/BİLGİ) + Türkçe açıklama + somut çözüm önerisi + kanıt.
5. **Yanlış pozitiflerden kaçın.** Yeni bir kural eklerken en az birkaç meşru, popüler uygulamada (ör. F-Droid'den) yanlış alarm vermediğini kontrol et.

## Geliştirme ortamı

```bash
git clone https://github.com/YasuoBey32/AlperDroid.git
cd AlperDroid
python3 -m unittest discover -s testler -v
python3 -m alperdroid ornek-apk hepsi -o /tmp/ornek
python3 -m alperdroid analiz /tmp/ornek/*.apk
```

## Nereye ne eklenir?

| Katkı | Dosya |
|---|---|
| Yeni izleyici SDK | `alperdroid/veri/izleyiciler.py` (ad, kategoriler, sınıf önekleri, ağ imzaları, web) |
| Yeni stalkerware göstergesi | `alperdroid/veri/stalkerware.py` (kaynağını belirt) |
| Yeni hedef banka/finans uygulaması | `alperdroid/veri/bankalar.py` |
| Yeni sır / C2 / API deseni | `alperdroid/veri/desenler.py` |
| İzin açıklaması | `alperdroid/veri/izinler.py` |
| Yeni tespit mantığı | `alperdroid/analiz/` altındaki ilgili modül |
| Yeni rapor biçimi | `alperdroid/rapor/` |

## Testler

- Her yeni kural için `testler/` altına **ağ gerektirmeyen** bir test ekle.
- Gerçek zararlı örneği repoya **koyma**. Bunun yerine `alperdroid/uretici.py` ile kuralı tetikleyen sentetik bir APK üret
  (`ornek_apk(..., ek_dosyalar=...)` veya yeni bir profil).
- APK dosyaları (`*.apk`) `.gitignore` ile dışlanır.

## Pull request

1. Konu dalı aç (`git checkout -b ozellik/yeni-kural`).
2. Testlerin geçtiğinden emin ol.
3. README'deki sayılar değiştiyse (izin/izleyici/aile sayısı) güncelle: `python3 -m alperdroid veritabani`.
4. Açıklamaya neyi neden değiştirdiğini ve hangi uygulamalarda denediğini yaz.

## Davranış kuralları

Saygılı ol. Stalkerware mağdurlarına yönelik metinlerde güvenliği önceleyen, suçlamayan bir dil kullan.
