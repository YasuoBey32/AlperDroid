<div align="center">

```
    _    _                 ____            _     _
   / \  | |_ __   ___ _ __|  _ \ _ __ ___ (_) __| |
  / _ \ | | '_ \ / _ \ '__| | | | '__/ _ \| |/ _` |
 / ___ \| | |_) |  __/ |  | |_| | | | (_) | | (_| |
/_/   \_\_| .__/ \___|_|  |____/|_|  \___/|_|\__,_|
          |_|
```

### 🛡️ "Bu uygulama casus mu, beni takip ediyor mu?"

**Saf Python ile Android APK güvenlik & gizlilik analizörü.** Stalkerware, bankacılık trojanı,
izleyici SDK, tehlikeli izin, gömülü sır ve imza sorunlarını tek komutla bulur; Türkçe açıklama ve
somut çözüm önerisiyle **100 üzerinden puan + AA–FF karne** verir.

[![testler](https://github.com/YasuoBey32/AlperDroid/actions/workflows/test.yml/badge.svg)](https://github.com/YasuoBey32/AlperDroid/actions/workflows/test.yml)
![Python](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Bağımlılık](https://img.shields.io/badge/ba%C4%9F%C4%B1ml%C4%B1l%C4%B1k-0-brightgreen)
![Platform](https://img.shields.io/badge/Termux%20%7C%20Kali%20%7C%20Linux%20%7C%20macOS-%E2%9C%94-black)
![Lisans](https://img.shields.io/badge/lisans-MIT-blue)
![Dil](https://img.shields.io/badge/dil-T%C3%BCrk%C3%A7e-red)

</div>

---

## ✨ Neden AlperDroid?

- 📱 **Telefonda çalışır.** Termux'ta kur, telefonundaki tüm uygulamaları root'suz tara (`alperdroid cihaz --onay`).
- 🧬 **Sıfır bağımlılık.** androguard, apktool, Java yok. AXML, ARSC, DEX, ASN.1/X.509, PKCS#7 ve APK İmza Bloğu
  (v1/v2/v3/v3.1) ayrıştırıcıları sıfırdan, saf Python standart kütüphanesiyle yazıldı.
- 🇹🇷 **Türkiye'ye özel.** 26 Türk bankası dahil 42 hedef uygulama, e-Devlet/PTT/kargo marka taklidi tespiti,
  ALO 183 / KADES yönlendirmeli stalkerware önerileri, tamamen Türkçe rapor.
- 🕵️ **Gerçek tehdit verisi.** 132 stalkerware ailesi (618 paket adı, 474 sertifika parmak izi, 1.349 C2 alan adı),
  432 izleyici SDK (Exodus Privacy yöntemi), 185 Türkçe açıklamalı Android izni.
- 📊 **5 rapor biçimi.** Renkli terminal, JSON, koyu temalı tek dosya HTML, Markdown ve **SARIF 2.1.0** (GitHub Code Scanning).
- 🔀 **Karşılaştırma.** İki APK arasındaki izin, izleyici, imza, bulgu ve alan adı farkı (Play ↔ F-Droid, resmi ↔ "mod").
- 🧪 **Kendi test APK'sını üretir.** `ornek-apk` komutu temiz/reklamlı/casus/banka profilli, gerçekten v1 imzalı
  sentetik APK üretir; internet ve gerçek zararlı gerekmeden her kural test edilir.

## 🔍 Neleri tespit eder?

| Modül | Tespitler |
|---|---|
| 🕵️ **Stalkerware** | Echap IOC veritabanında paket adı ve imza sertifikası SHA-1 eşleşmesi (KRİTİK), bilinen C2 alan adları, casus terimleri (keylogger, hide_app_icon, upload_sms…), "System Service" gibi sistem kılığı, simgesiz kurulum |
| 🏦 **Bankacılık trojanı** | Erişilebilirlik + SMS + İnternet kalıbı, overlay hedef listesi (Türk bankaları), USSD arama yönlendirme (`*21*`), marka taklidi (Ziraat, Garanti, e-Devlet, PTT, WhatsApp, Chrome…), `dispatchGesture` / `performGlobalAction` |
| 🔑 **İzinler** | 185 izin için Türkçe açıklama + 0–10 risk puanı, tehlikeli kombinasyonlar (SMS okuma + İnternet, konum + mikrofon + rehber "gözetim profili"), özel erişim izinleri |
| 📡 **İzleyiciler** | 432 SDK, 593 kod imzası; reklam / analitik / profilleme / konum / kimlik kategorileri (bisect ile milisaniyeler içinde) |
| ⚙️ **Manifest** | `debuggable`, `allowBackup`, şifresiz HTTP, `networkSecurityConfig` (kullanıcı CA'sına güven, cleartext domain), dışa açık korumasız bileşenler, eski `targetSdk`, SMS önceliği ≥ 999, açılışta başlama, cihaz yöneticisi, bildirim dinleyici |
| 🧠 **Kod (DEX)** | 36 şüpheli API: SMS gönderme/gizleme, dinamik kod yükleme, kabuk/root komutları, cihaz kilitleme/silme, ekran/ses kaydı, pano, IMEI, `Settings.Secure.putString`… |
| 🌐 **Ağ & C2** | URL / alan adı / IP / e-posta çıkarımı, şifresiz HTTP adresleri, Telegram Bot API, ngrok, DuckDNS/No-IP, trycloudflare, `gate.php`/`inject.php` panel yolları, Discord webhook |
| 🗝️ **Gömülü sırlar** | 22 desen: özel anahtar (PEM), AWS, GitHub, Stripe, Slack, Telegram bot jetonu, OpenAI, Firebase FCM, JWT, URL içinde parola… (değerler maskelenir) |
| ✍️ **İmza** | v1/v2/v3/v3.1 şemaları, Janus (CVE-2017-13156), Android Debug sertifikası, **AOSP test anahtarları**, SHA-1/MD5 imza, kısa RSA, çok yeni sertifika, Google Play damgası |
| 🧱 **Gizlenme** | Paketleyiciler (Jiagu, Bangcle, Legu, DexProtector…), assets içinde gömülü DEX/APK, ZIP hileleri (sahte şifreleme bayrağı), analiz araçlarını bozan AXML anormallikleri, emülatör/Frida/root tespiti |
| 🦠 **VirusTotal** *(isteğe bağlı)* | `--vt` + `VT_API_KEY`: yalnızca SHA-256 sorgulanır, dosya **asla yüklenmez** |

## 📈 Canlı test sonuçları (gerçek APK'lar)

Aşağıdaki tablo gerçek APK'lar üzerinde `alperdroid analiz` çalıştırılarak üretildi. Tüm raporlar [`ornekler/`](ornekler/) klasöründe.

| Uygulama | Sürüm | Boyut | İzin | İzleyici | 🔒 Gizlilik | 🛡️ Güvenlik | Karar | Süre |
|---|---|---|---|---|---|---|---|---|
| Binary Eye (F-Droid) | 1.76.1 | 7,2 MB | 12 | 0 | **92 AA** | **94 AA** | 🟢 GÜVENLİ | 0,3 sn |
| Termux (F-Droid) | 0.118.3 | 108,6 MB | 15 | 0 | **94 AA** | **80 BB** | 🟢 GÜVENLİ | 0,7 sn |
| F-Droid | 2.0.3 | 12,2 MB | 31 | 1 (ACRA) | **83 BB** | **80 BB** | 🟢 GÜVENLİ | 2,2 sn |
| Bitwarden (F-Droid derlemesi) | 2026.12.0 | 95,8 MB | 14 | 0 | **84 BB** | **79 CB** | 🟡 DİKKAT | 1,4 sn |
| Bitwarden (Google Play derlemesi) | 2026.12.0 | 140,3 MB | 16 | 1 (Crashlytics) | **83 BB** | **77 CB** | 🟡 DİKKAT | 2,1 sn |
| Telegram (web sürümü) | 13.4.6 | 93,6 MB | 73 | 0 | **66 CC** | **67 CC** | 🟡 DİKKAT | 1,6 sn |
| 🧪 Sentetik "casus" profili | 7.0 | 4,5 KB | 19 | 0 | **19 FF** | **7 FF** | 🔴 TEHLİKELİ | <0,1 sn |
| 🧪 Sentetik "banka" profili | 3.1 | 3,9 KB | 10 | 0 | **34 FF** | **21 FF** | 🔴 TEHLİKELİ | <0,1 sn |

> Bitwarden'ın "DİKKAT" kararı, şifre yöneticisinin doğası gereği tanımladığı erişilebilirlik/otomatik doldurma servisinden gelir;
> AlperDroid bunu gizlemez, gerekçesiyle gösterir. Karar bir **gösterge**dir, hüküm değil.

### 🔀 Bitwarden: Google Play ↔ F-Droid karşılaştırması

```text
┌─ ÖZET ──────────────────────────────────────────────────────────────
  • Aynı paket (com.x8bit.bitwarden): 2026.12.0 → 2026.12.0
  • İMZALAR FARKLI (Unknown ↔ Bitwarden): biri diğerinin üzerine güncelleme olarak kurulamaz.
  • İzleyici farkı: +0 / -1 (1 → 0).
  • İzin farkı: +0 / -2.
  • Gizlilik puanı +1 (83 → 84).
  • Güvenlik puanı +2 (77 → 79).
┌─ SAYILAR ───────────────────────────────────────────────────────────
  Boyut (bayt)           140.3 MB → 95.8 MB      -44.5 MB
  Bileşen                      43 → 25           -18
  Sınıf                     22184 → 18825        -3359
┌─ İZİNLER (+0 / -2) ─────────────────────────────────────────────────
  - com.android.vending.BILLING
  - com.google.android.c2dm.permission.RECEIVE
┌─ İZLEYİCİLER (+0 / -1) ─────────────────────────────────────────────
  - Google CrashLytics
┌─ ALAN ADLARI (+0 / -5) ─────────────────────────────────────────────
  - bitwarden-c2b35.firebaseio.com
  - firebase-settings.crashlytics.com …
```

F-Droid derlemesi Google Play Hizmetleri / Firebase bağımlılıklarını tamamen çıkarmış: 1 izleyici, 2 izin, 5 Google alan adı ve 3.359 sınıf daha az.
Tam rapor: [`ornekler/karsilastirma_bitwarden_play_vs_fdroid.html`](ornekler/karsilastirma_bitwarden_play_vs_fdroid.html) · [`.md`](ornekler/karsilastirma_bitwarden_play_vs_fdroid.md)

### ☠️ Örnek çıktı: sentetik stalkerware profili

```text
┌─ KARNE ─────────────────────────────────────────────────────────────
  Gizlilik   █████░░░░░░░░░░░░░░░░░░░  19/100  FF  Kaldı. Bu uygulama verine/cihazına tehdit oluşturuyor.
  Güvenlik   ██░░░░░░░░░░░░░░░░░░░░░░   7/100  FF  Kaldı. Bu uygulama verine/cihazına tehdit oluşturuyor.
   KRİTİK 2    YÜKSEK 20    ORTA 19    DÜŞÜK 15    BİLGİ 3

    KARAR: TEHLİKELİ    Kritik bulgular: Bankacılık trojanı kalıbı: Erişilebilirlik + SMS okuma + İnternet; Bilinen stalkerware: TheTruthSpy

  ☠ KRİTİK Bilinen stalkerware: TheTruthSpy
           Bu uygulama, kişileri gizlice izlemek için kullanılan 'TheTruthSpy' stalkerware
           ailesiyle eşleşiyor (diğer adları: Copy9, InoSPy, ExactSpy, FoneTracker, GuestSpy).
           ➜ Kaldırmadan önce güvenliğinizi düşünün: kaldırma işlemi kuran kişiye bildirilebilir.
           Güvendiğiniz biriyle veya destek hattıyla (ALO 183, KADES uygulaması, acil durumda 112)
           planlayın; sonra uygulamayı kaldırın, Google hesabı ve iCloud şifrelerinizi değiştirin.
  ✖ YÜKSEK Şüpheli sunucu altyapısı: Telegram Bot API
  ✖ YÜKSEK Şüpheli sunucu altyapısı: Dinamik DNS (DuckDNS)
  ✖ YÜKSEK Sistem uygulaması kılığı: 'System Service'
  ✖ YÜKSEK Debug sertifikasıyla imzalı
  ✖ YÜKSEK SMS'leri varsayılan uygulamadan ÖNCE yakalıyor (öncelik ≥ 999)
  ✖ YÜKSEK Cihaz yöneticisi + Erişilebilirlik: kaldırılması zor zararlı kalıbı
  …
```

Tam çıktı: [`ornekler/sentetik/terminal_casus.txt`](ornekler/sentetik/terminal_casus.txt)

## 🚀 Kurulum

```bash
git clone https://github.com/YasuoBey32/AlperDroid.git
cd AlperDroid
bash kur.sh            # Termux / Debian / Ubuntu / Kali / Arch / Fedora / macOS
```

veya doğrudan pip ile:

```bash
pip install git+https://github.com/YasuoBey32/AlperDroid.git
```

Kurulum gerektirmeden: `python3 -m alperdroid ...` (yalnızca Python 3.8+ gerekir).

**Termux (telefonda):**

```bash
pkg install python git
git clone https://github.com/YasuoBey32/AlperDroid.git && cd AlperDroid && bash kur.sh
alperdroid cihaz --onay          # telefondaki tüm 3. taraf uygulamaları tara
```

## 🧰 Komutlar

| Komut | Açıklama |
|---|---|
| `alperdroid` | Etkileşimli Türkçe menü |
| `alperdroid analiz app.apk` | Terminal karnesi + bulgular |
| `alperdroid analiz app.apk -v` | Kanıtlar ve BİLGİ seviyesindeki bulgularla ayrıntılı çıktı |
| `alperdroid analiz app.apk --html r.html --json r.json --md r.md --sarif r.sarif` | Rapor dosyaları |
| `alperdroid analiz app.apk -o raporlar/` | Dört biçimi birden klasöre yaz |
| `alperdroid analiz indirilenler/ "*.apk"` | Klasör / joker ile toplu analiz + özet tablosu |
| `alperdroid analiz app.apk --json - -s` | JSON'u standart çıktıya bas (`jq` ile birleştir) |
| `alperdroid analiz app.apk --esik 70` | Puanlardan biri 70'in altındaysa çıkış kodu 3 (CI/CD için) |
| `alperdroid analiz app.apk --vt` | VirusTotal hash sorgusu (`export VT_API_KEY=...`) |
| `alperdroid analiz app.apk --json r.json --manifest` | JSON'a çözülmüş AndroidManifest.xml'i ekle |
| `alperdroid karsilastir eski.apk yeni.apk --html fark.html` | İki APK karşılaştırması (JSON/HTML/MD) |
| `alperdroid cihaz --onay` | Termux'ta `pm list packages -f -3` ile telefondaki uygulamaları tara |
| `alperdroid cihaz --onay --adb --paket bank -o raporlar/` | Bilgisayardan ADB ile, filtreli tarama + rapor |
| `alperdroid izin READ_SMS` | Türkçe izin sözlüğü |
| `alperdroid izin --ara konum` | İzin veritabanında arama (riske göre sıralı) |
| `alperdroid izleyiciler --ara facebook -v` | İzleyici veritabanında arama |
| `alperdroid izleyiciler --kategori Reklam` | Kategoriye göre izleyiciler |
| `alperdroid ornek-apk hepsi -o ornek/` | Test için temiz / reklamli / casus / banka profilli zararsız APK üret |
| `alperdroid veritabani` | Gömülü veritabanı istatistikleri |

### GitHub Code Scanning (SARIF)

```yaml
- run: pip install git+https://github.com/YasuoBey32/AlperDroid.git
- run: alperdroid analiz app/build/outputs/apk/release/app-release.apk -s --sarif alperdroid.sarif --esik 60
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: alperdroid.sarif }
```

## 🧮 Puanlama

Her bulgu bir seviye (KRİTİK / YÜKSEK / ORTA / DÜŞÜK / BİLGİ) ve etki alanı (gizlilik, güvenlik veya ikisi) taşır.
Puan = `100 · e^(-risk/120)`; aynı kategoriden gelen risk 40 ile sınırlanır (30 izleyici tek başına puanı sıfırlamaz),
KRİTİK bulgular sınıra takılmaz.

| Not | Puan | Anlam |
|---|---|---|
| **AA** | 90–100 | Örnek davranış |
| **BA** | 85–89 | Çok iyi |
| **BB** | 80–84 | İyi |
| **CB** | 75–79 | Orta üstü |
| **CC** | 65–74 | Orta, belirgin riskler |
| **DC** | 55–64 | Zayıf |
| **DD** | 45–54 | Kötü |
| **FF** | 0–44 | Tehdit |

**Karar:** zararlı/stalkerware/bankacı/C2 kategorisinde KRİTİK bulgu, 2+ KRİTİK veya güvenlik < 40 → 🔴 **TEHLİKELİ**;
herhangi bir KRİTİK/YÜKSEK, gizlilik < 65 veya güvenlik < 70 → 🟡 **DİKKAT**; aksi halde 🟢 **GÜVENLİ**.

## 🏗️ Mimari

```
AlperDroid/
├── alperdroid/
│   ├── cli.py                 # argparse alt komutları + Türkçe menü
│   ├── cekirdek.py            # Bulgu, AnalizSonucu, puanlama, AA–FF karne
│   ├── renk.py                # ANSI renkler, ASCII afiş (NO_COLOR destekli)
│   ├── bicimler/              # Saf Python ayrıştırıcılar
│   │   ├── apk.py             #   ZIP + hile toleransı (Android gibi yerel başlıktan okuma)
│   │   ├── axml.py            #   Android ikili XML (bozuk/karartılmış manifest toleransı)
│   │   ├── arsc.py            #   resources.arsc kaynak tablosu (dil/uygulama adı)
│   │   ├── dex.py             #   DEX dize/tip/sınıf/metot tabloları, MUTF-8
│   │   ├── asn1.py            #   DER, X.509, PKCS#7
│   │   ├── imza.py            #   v1 JAR + APK İmza Bloğu v2/v3/v3.1
│   │   └── manifest.py        #   bileşenler, niyet filtreleri, varsayılan exported kuralları
│   ├── analiz/                # Tespit modülleri
│   │   ├── sertifika.py  manifest_denetimi.py  izin.py
│   │   ├── sir_ve_ag.py  izleyici.py  zararli.py  baglam.py
│   ├── veri/                  # Veritabanları
│   │   ├── izinler.py         #   185 izin (Türkçe)
│   │   ├── izleyiciler.py     #   432 izleyici / 593 kod imzası
│   │   ├── stalkerware.py     #   132 aile (Echap, CC-BY 4.0)
│   │   ├── bankalar.py        #   42 hedef uygulama (26 Türk bankası)
│   │   └── desenler.py        #   22 sır, 36 API, 10 C2 deseni
│   ├── rapor/                 # terminal · json · html · markdown · sarif
│   ├── karsilastir.py         # iki APK farkı
│   ├── cihaz.py               # Termux (pm) / ADB toplu tarama
│   ├── virustotal.py          # isteğe bağlı hash sorgusu
│   └── uretici.py             # AXML + DEX + RSA/X.509/PKCS#7 ile sentetik APK üretici
├── testler/                   # 20 ağsız unittest
├── ornekler/                  # gerçek APK'lardan üretilmiş raporlar
├── kur.sh  pyproject.toml  .github/workflows/test.yml
```

## 🧪 Testler

```bash
python3 -m unittest discover -s testler -v
```

20 test, ağ bağlantısı gerektirmez: AXML/DEX gidiş-dönüş, RSA imza doğrulama, v1 imza yapısı, bozuk dosya hataları,
dört profilin tespit sonuçları, AOSP testkey, ZIP hilesi, imzasız APK, gömülü DEX, puanlama, HTML kaçış (XSS),
SARIF yapısı, karşılaştırma, `pm` çıktı ayrıştırma, VirusTotal yanıt işleme ve CLI komutları.
CI: GitHub Actions, Python 3.10 / 3.12 / 3.13.

## ⚠️ Bilinen sınırlamalar

- **Statik analizdir.** Uygulama çalıştırılmaz; çalışırken indirilen kod, şifreli yükler (paketleyiciler) ve sunucu tarafı davranış görülmez.
- İmzalar **kriptografik olarak doğrulanmaz** (sertifika kimliği ve meta veri çıkarılır). Bütünlük için `apksigner verify` kullanın.
- Flutter / React Native / Unity uygulamalarında mantığın bir kısmı DEX dışındadır; DEX tabanlı tespitler o kısmı kapsamaz (rapor bunu belirtir).
- Split APK / AAB / XAPK paketlerinde yalnızca temel APK (`base.apk`) analiz edilir.
- Meşru uygulamalar (şifre yöneticileri, erişilebilirlik araçları, ebeveyn denetimi) güçlü yetkiler nedeniyle "DİKKAT" alabilir; bulgular gerekçesiyle okunmalıdır.

## 🗺️ Yol haritası

- [ ] Split APK (`.apks`/`.xapk`) ve AAB desteği
- [ ] DEX bayt kodu düzeyinde çağrı grafiği (hangi sınıf hangi API'yi çağırıyor)
- [ ] Yerel kütüphane (`.so`) dize ve sembol analizi
- [ ] Stalkerware / izleyici veritabanı için otomatik güncelleme komutu
- [ ] MobSF / Exodus JSON içe aktarma ve karşılaştırma
- [ ] Web paneli (yerel, tek dosya)

## ⚖️ Yasal uyarı

AlperDroid **yalnızca savunma, tespit ve eğitim** amaçlıdır. Kendi cihazınızı ve uygulamalarınızı korumak, şüpheli bir
APK'yı kurmadan önce incelemek ve güvenlik eğitimi için tasarlanmıştır. Saldırı, exploit veya izinsiz erişim özelliği içermez.
`cihaz` komutu yalnızca **sahibi olduğunuz** veya açık yazılı izin aldığınız cihazlarda, `--onay` bayrağıyla çalışır.
Başkasının telefonunu izinsiz incelemek TCK 243–245 ve KVKK kapsamında suçtur.

Stalkerware'den şüpheleniyorsanız: kaldırmadan önce güvenliğinizi planlayın. **ALO 183** (Sosyal Destek Hattı),
**KADES** uygulaması, acil durumda **112**.

Stalkerware göstergeleri [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) (CC-BY 4.0),
izleyici imzaları [Exodus Privacy](https://exodus-privacy.eu.org/) yöntemine dayanır. Teşekkürler!

## 🤝 Katkı

Katkılar memnuniyetle karşılanır; bkz. [CONTRIBUTING.md](CONTRIBUTING.md).

## 👨‍💻 Geliştirici

**Eren Yılmaz** · [@YasuoBey32](https://github.com/YasuoBey32)

MIT Lisansı © 2026 Eren Yılmaz
