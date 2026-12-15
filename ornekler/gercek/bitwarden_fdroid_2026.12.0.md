# 🛡️ AlperDroid Raporu: Bitwarden

> 🟡 **KARAR: DİKKAT** · Erişilebilirlik servisi tanımlıyor

| Karne | Puan | Not | Yorum |
|---|---|---|---|
| 🔒 Gizlilik | **84/100** | **BB** | İyi. Birkaç noktaya dikkat. |
| 🛡️ Güvenlik | **79/100** | **CB** | Orta üstü. Bazı izinler/izleyiciler gözden geçirilmeli. |

**Bulgular:** 🟥 KRİTİK: 0 · 🔴 YÜKSEK: 1 · 🟠 ORTA: 3 · 🔵 DÜŞÜK: 6 · ⚪ BİLGİ: 3

## 📦 Uygulama

| Alan | Değer |
|---|---|
| Paket | `com.x8bit.bitwarden` |
| Sürüm | 2026.12.0 (kod 22118) |
| Dosya | bitwarden-fdroid.apk |
| Boyut | 95.8 MB |
| SHA-256 | `d48b2ac731fa540de33a87e2949951985644cde3f49feb66c64e8886861a859a` |
| Android | min Android 10 (API 29) · hedef Android 17 (API 37) |
| İmza | v2 |
| İçerik | 14 izin · 25 bileşen · 2 DEX · 18825 sınıf |
| Çerçeve | — |
| VirusTotal | [hash ile ara](https://www.virustotal.com/gui/file/d48b2ac731fa540de33a87e2949951985644cde3f49feb66c64e8886861a859a) |

## 🔎 Bulgular (13)

### 🔴 YÜKSEK · Erişilebilirlik servisi tanımlıyor

Uygulama bir erişilebilirlik servisi içeriyor. Etkinleştirilirse ekrandaki her şeyi okuyabilir, sizin yerinize dokunabilir ve kendine izin verebilir. Android'in en güçlü ve en çok kötüye kullanılan yetkisidir.

**➜ Öneri:** Erişilebilirlik iznini YALNIZCA gerçekten engelli erişimi aracı olan, güvendiğiniz uygulamalara verin. Ayarlar > Erişilebilirlik > İndirilen uygulamalar'dan kapatın.

<details><summary>Kanıt</summary>

```
com.x8bit.bitwarden.Accessibility.AccessibilityService
```
</details>

### 🟠 ORTA · Kullanıcının yüklediği sertifikalara güveniliyor

Uygulama, kullanıcı tarafından yüklenen kök sertifikalara güveniyor; cihaza sahte sertifika yükletilirse (ör. kurumsal/kötü niyetli profil) HTTPS trafiği okunabilir.

**➜ Öneri:** Geliştiriciyseniz <certificates src="user"/> satırını yalnızca debug-overrides içinde kullanın.

<details><summary>Kanıt</summary>

```
<certificates src="user"/>
```
</details>

### 🟠 ORTA · Erişilebilirlik ile otomatik eylem/dokunma

Erişilebilirlik ile başka uygulamaların düğmelerine tıklıyor/metin yazıyor.

**➜ Öneri:** Erişilebilirlik iznini bu uygulamaya vermeyin.

<details><summary>Kanıt</summary>

```
Landroid/view/accessibility/AccessibilityNodeInfo;.performAction
```
</details>

### 🟠 ORTA · Otomatik doldurma servisi tanımlıyor

Parola yöneticisi gibi formlara erişir; güvenilmeyen bir uygulamada şifreleriniz risk altındadır.

**➜ Öneri:** Klavye/otomatik doldurma uygulamalarını yalnızca güvenilir geliştiricilerden seçin.

<details><summary>Kanıt</summary>

```
com.x8bit.bitwarden.Autofill.AutofillService
```
</details>

### 🔵 DÜŞÜK · Bazı alan adları için şifresiz trafik serbest

Ağ güvenlik yapılandırması belirli alan adlarına HTTP izni veriyor.

**➜ Öneri:** Bu alan adlarının HTTPS'e taşınması önerilir.

<details><summary>Kanıt</summary>

```
c.lencr.org
c.pki.goog
crls.certainly.com
o.pki.goog
ocsp.sectigo.com
```
</details>

### 🔵 DÜŞÜK · Şifresiz HTTP adresleri (2)

Kodda https yerine http:// ile başlayan adresler var. Bu adreslere giden veri ağdaki herkes tarafından okunabilir/değiştirilebilir.

**➜ Öneri:** Geliştiriciyseniz tüm uç noktaları HTTPS'e taşıyın.

<details><summary>Kanıt</summary>

```
http://bitwarden.com/help/fingerprint-phrase
http://domain.com
```
</details>

### 🔵 DÜŞÜK · Kabuk komutu çalıştırma

Kabuk (shell) komutu çalıştırıyor.

<details><summary>Kanıt</summary>

```
Ljava/lang/Runtime;.exec
```
</details>

### 🔵 DÜŞÜK · Bileşen/simge açıp kapatma

Kendi bileşenlerini açıp kapatıyor; başlatıcı simgesini gizlemek için kullanılabilir.

<details><summary>Kanıt</summary>

```
Landroid/content/pm/PackageManager;.setComponentEnabledSetting
```
</details>

### 🔵 DÜŞÜK · Panoyu okuma

Panoyu (kopyaladığın metni) okuyor.

<details><summary>Kanıt</summary>

```
Landroid/content/ClipboardManager;.getPrimaryClip
```
</details>

### 🔵 DÜŞÜK · Kamera izni

Fotoğraf ve video çekebilir. Ön planda değilken kullanımı Android 9+ ile kısıtlıdır.

**➜ Öneri:** Kamerayı 'Her seferinde sor' olarak ayarlayın.

<details><summary>Kanıt</summary>

```
android.permission.CAMERA
```
</details>

### ⚪ BİLGİ · Finans uygulaması adları geçiyor (1)

Kodda birkaç banka/finans uygulamasının paket adı var (paylaşım, yönlendirme veya uyumluluk için olabilir).

<details><summary>Kanıt</summary>

```
Binance (com.binance.dev)
```
</details>

### ⚪ BİLGİ · Dışa açık etkinlik (2)

Diğer uygulamalar ve web bağlantıları bu ekranları doğrudan açabilir (derin bağlantılar, paylaşım hedefleri). Genellikle normaldir; girdileri doğrulanmalıdır.

**➜ Öneri:** Geliştiriciyseniz dışa açık etkinliklerin gelen Intent verisini doğruladığından emin olun.

<details><summary>Kanıt</summary>

```
.AutofillCallbackActivity
.AuthCallbackActivity
```
</details>

### ⚪ BİLGİ · Telefon açılınca otomatik başlıyor

Uygulama cihaz açılışını dinliyor; hatırlatıcı/alarm uygulamalarında normaldir, zararlılar ise kalıcılık için kullanır.

<details><summary>Kanıt</summary>

```
androidx.work.impl.background.systemalarm.RescheduleReceiver
```
</details>

## 🔑 İzinler (14)

| Risk | İzin | Koruma | Açıklama |
|---|---|---|---|
| 7 | **Kamera**<br>`android.permission.CAMERA` | Tehlikeli (sorulur) | Fotoğraf ve video çekebilir. Ön planda değilken kullanımı Android 9+ ile kısıtlıdır. |
| 4 | **READ_USER_DICTIONARY**<br>`android.permission.READ_USER_DICTIONARY` | Sistem | Veritabanında olmayan Android sistem izni. |
| 3 | **Yerel ağ erişimi**<br>`android.permission.ACCESS_LOCAL_NETWORK` | Tehlikeli (sorulur) | Ev/ofis ağındaki diğer cihazlara bağlanabilir. |
| 3 | **Açılışta başlama**<br>`android.permission.RECEIVE_BOOT_COMPLETED` | Normal | Telefon açılınca kendiliğinden çalışır. Kalıcılık için zararlıların hepsi kullanır. |
| 2 | **Ön plan servisi**<br>`android.permission.FOREGROUND_SERVICE` | Normal | Bildirimle sürekli çalışan servis başlatabilir. |
| 2 | **NFC**<br>`android.permission.NFC` | Normal | NFC ile temassız iletişim kurar. |
| 1 | **İnternet erişimi**<br>`android.permission.INTERNET` | Normal | İnternete bağlanabilir. Tek başına zararsız ama topladığı veriyi dışarı göndermenin yoludur. |
| 1 | **Bildirim gösterme**<br>`android.permission.POST_NOTIFICATIONS` | Tehlikeli (sorulur) | Bildirim gönderebilir (Android 13+ sorulur). |
| 1 | **Biyometrik doğrulama**<br>`android.permission.USE_BIOMETRIC` | Normal | Parmak izi/yüz ile doğrulama ister (veriyi görmez). |
| 1 | **Parmak izi (eski)**<br>`android.permission.USE_FINGERPRINT` | Normal | Parmak izi ile doğrulama ister. |
| 1 | **Uykuyu engelleme**<br>`android.permission.WAKE_LOCK` | Normal | Ekran kapalıyken işlemciyi uyanık tutabilir. |
| 1 | **HEADSET_CAMERA**<br>`horizons.permission.HEADSET_CAMERA` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 0 | **Ağ durumunu görme**<br>`android.permission.ACCESS_NETWORK_STATE` | Normal | Bağlantı olup olmadığını görür. |
| 0 | **DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION**<br>`com.x8bit.bitwarden.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | İmza/Bağlama | Uygulamanın kendi iç izni (zararsız). |

## 👁️ İzleyiciler (0)

✅ Bilinen izleyici SDK bulunmadı.

## 🌐 Ağ

**35 alan adı**, 2 şifresiz HTTP adresi.

<details><summary>Alan adları</summary>

- `api.bitwarden-gov.com`
- `api.bitwarden.com`
- `api.bitwarden.eu`
- `api.pwnedpasswords.com`
- `app.addy.io`
- `app.simplelogin.io`
- `bitwarden.com`
- `bitwarden.company.com`
- `digitalassetlinks.googleapis.com`
- `domain.com`
- `events.bitwarden-gov.com`
- `events.bitwarden.com`
- `events.bitwarden.eu`
- `goo.gle`
- `gw.dev.bitwarden.pw`
- `gw.stg.bitwarden.pw`
- `icons.bitwarden-gov.com`
- `icons.bitwarden.eu`
- `icons.bitwarden.net`
- `identity.bitwarden-gov.com`
- `identity.bitwarden.com`
- `identity.bitwarden.eu`
- `notifications.bitwarden.com`
- `notifications.bitwarden.eu`
- `play.google.com`
- `qa-team.sh.bitwarden.pw`
- `send.bitwarden-gov.com`
- `send.bitwarden.com`
- `vault.bitwarden-gov.com`
- `vault.bitwarden.com`
- `vault.bitwarden.eu`
- `vault.fedramp.usdev.bitwarden.pw`
- `vault.qa.bitwarden.pw`
- `vault.usdev.bitwarden.pw`
- `youtrack.jetbrains.com`
</details>


## ✍️ İmza sertifikası

- **O=Bitwarden, OU=IT, CN=Bitwarden** · RSA 2048 bit · SHA256withRSA · SHA-256 `de6ec91431557995297bf3e65bc80349bc603a04708160618c86bc9994171c90`

---
*AlperDroid v1.0.0 · 2026-12-15T14:37:35 · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*
