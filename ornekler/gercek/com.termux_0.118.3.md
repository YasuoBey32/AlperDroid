# 🛡️ AlperDroid Raporu: Termux

> 🟢 **KARAR: GÜVENLİ** · Ciddi bir zararlı/casus göstergesi bulunmadı.

| Karne | Puan | Not | Yorum |
|---|---|---|---|
| 🔒 Gizlilik | **94/100** | **AA** | Örnek davranış. Gizliliğine ve güvenliğine saygılı. |
| 🛡️ Güvenlik | **80/100** | **BB** | İyi. Birkaç noktaya dikkat. |

**Bulgular:** 🟥 KRİTİK: 0 · 🔴 YÜKSEK: 0 · 🟠 ORTA: 5 · 🔵 DÜŞÜK: 7 · ⚪ BİLGİ: 2

## 📦 Uygulama

| Alan | Değer |
|---|---|
| Paket | `com.termux` |
| Sürüm | 0.118.3 (kod 1002) |
| Dosya | com.termux.apk |
| Boyut | 108.6 MB |
| SHA-256 | `e6265a57eb5ca363808488e3b01955958bed93bc0c8a0d281849b363b11027ec` |
| Android | min Android 7.0 (API 24) · hedef Android 9 (API 28) |
| İmza | v1, v2, v3 |
| İçerik | 15 izin · 12 bileşen · 1 DEX · 2696 sınıf |
| Çerçeve | — |
| VirusTotal | [hash ile ara](https://www.virustotal.com/gui/file/e6265a57eb5ca363808488e3b01955958bed93bc0c8a0d281849b363b11027ec) |

## 🔎 Bulgular (14)

### 🟠 ORTA · Sistem izni isteniyor: Güvenli ayarları değiştirme

Erişilebilirlik servislerini açmak dahil kritik ayarları değiştirebilir (ADB ile verilebilir). Bu izin yalnızca sistem/üretici uygulamalarına verilir; normal bir uygulamanın istemesi niyet hakkında ipucu verir.

**➜ Öneri:** Uygulamanın neden bu sistem iznini istediğini sorgulayın.

<details><summary>Kanıt</summary>

```
android.permission.WRITE_SECURE_SETTINGS
```
</details>

### 🟠 ORTA · Tüm dosyalara erişim izni

Telefondaki neredeyse tüm dosyalara erişir. Dosya yöneticisi dışındaki uygulamalarda şüphelidir.

**➜ Öneri:** Yalnızca seçtiğiniz fotoğraflara erişim verin (Android 14+ 'Seçili fotoğraflar').

<details><summary>Kanıt</summary>

```
android.permission.MANAGE_EXTERNAL_STORAGE
```
</details>

### 🟠 ORTA · Sistem izni isteniyor: Sistem günlüklerini okuma

Diğer uygulamaların günlük (log) kayıtlarını okuyabilir; içlerinde hassas veri olabilir. Bu izin yalnızca sistem/üretici uygulamalarına verilir; normal bir uygulamanın istemesi niyet hakkında ipucu verir.

**➜ Öneri:** Uygulamanın neden bu sistem iznini istediğini sorgulayın.

<details><summary>Kanıt</summary>

```
android.permission.READ_LOGS
```
</details>

### 🟠 ORTA · Diğer uygulamaların üzerinde gösterme (overlay) izni

Başka uygulamaların üstüne pencere çizebilir. Bankacılık trojanları banka uygulamasının üstüne sahte giriş ekranı (overlay) koyarak şifreni çalar.

**➜ Öneri:** Bu özel izni Ayarlar > Uygulamalar > Özel uygulama erişimi'nden kapatın.

<details><summary>Kanıt</summary>

```
android.permission.SYSTEM_ALERT_WINDOW
```
</details>

### 🟠 ORTA · Sistem izni isteniyor: Sistem durumu dökümü

Sistem servislerinin iç durumunu okur. Bu izin yalnızca sistem/üretici uygulamalarına verilir; normal bir uygulamanın istemesi niyet hakkında ipucu verir.

**➜ Öneri:** Uygulamanın neden bu sistem iznini istediğini sorgulayın.

<details><summary>Kanıt</summary>

```
android.permission.DUMP
```
</details>

### 🔵 DÜŞÜK · Emülatör / Frida / Xposed tespiti (analiz karşıtı)

Uygulama emülatörde veya kanca araçları altında çalışıp çalışmadığını kontrol ediyor. Güvenlik odaklı uygulamalarda koruma, zararlılarda ise sandbox analizinden kaçma amaçlıdır.

<details><summary>Kanıt</summary>

```
lsposed
```
</details>

### 🔵 DÜŞÜK · Kabuk komutu çalıştırma

Kabuk (shell) komutu çalıştırıyor.

<details><summary>Kanıt</summary>

```
Ljava/lang/Runtime;.exec
```
</details>

### 🔵 DÜŞÜK · Panoyu okuma

Panoyu (kopyaladığın metni) okuyor.

<details><summary>Kanıt</summary>

```
Landroid/content/ClipboardManager;.getPrimaryClip
```
</details>

### 🔵 DÜŞÜK · Uygulama yükleme isteği izni

Başka APK'lar indirip kurulum başlatabilir. 'Dropper' zararlılar asıl zararlıyı sonradan böyle indirir.

**➜ Öneri:** Ayarlar > Özel uygulama erişimi > Bilinmeyen uygulamaları yükle'den izni kaldırın.

<details><summary>Kanıt</summary>

```
android.permission.REQUEST_INSTALL_PACKAGES
```
</details>

### 🔵 DÜŞÜK · Kullanım istatistikleri izni

Hangi uygulamayı ne zaman, ne kadar kullandığını görür; ön plandaki uygulamayı tespit edip overlay saldırısı zamanlamak için kullanılır.

**➜ Öneri:** Bu özel izni Ayarlar > Uygulamalar > Özel uygulama erişimi'nden kapatın.

<details><summary>Kanıt</summary>

```
android.permission.PACKAGE_USAGE_STATS
```
</details>

### 🔵 DÜŞÜK · Depolamaya yazma izni

Paylaşılan depolamadaki dosyaları değiştirebilir/silebilir.

**➜ Öneri:** Yalnızca seçtiğiniz fotoğraflara erişim verin (Android 14+ 'Seçili fotoğraflar').

<details><summary>Kanıt</summary>

```
android.permission.WRITE_EXTERNAL_STORAGE
```
</details>

### 🔵 DÜŞÜK · Eski hedef SDK (28)

Uygulama Android 9 davranışını hedefliyor; daha yeni Android'lerin gizlilik korumalarından (paket görünürlüğü, kapsamlı depolama vb.) kısmen muaf.

**➜ Öneri:** Geliştiriciyseniz targetSdkVersion'ı güncelleyin (Google Play şu an en az 34-35 istiyor).

<details><summary>Kanıt</summary>

```
targetSdkVersion=28
```
</details>

### ⚪ BİLGİ · Dışa açık etkinlik (3)

Diğer uygulamalar ve web bağlantıları bu ekranları doğrudan açabilir (derin bağlantılar, paylaşım hedefleri). Genellikle normaldir; girdileri doğrulanmalıdır.

**➜ Öneri:** Geliştiriciyseniz dışa açık etkinliklerin gelen Intent verisini doğruladığından emin olun.

<details><summary>Kanıt</summary>

```
.app.activities.SettingsActivity
.filepicker.TermuxFileReceiverActivity
.HomeActivity
```
</details>

### ⚪ BİLGİ · Paylaşılan kullanıcı kimliği: com.termux

Aynı geliştiricinin diğer uygulamalarıyla verilerini paylaşabilir (kullanımdan kaldırılmış özellik).

<details><summary>Kanıt</summary>

```
com.termux
```
</details>

## 🔑 İzinler (15)

| Risk | İzin | Koruma | Açıklama |
|---|---|---|---|
| 9 | **Güvenli ayarları değiştirme**<br>`android.permission.WRITE_SECURE_SETTINGS` | Sistem | Erişilebilirlik servislerini açmak dahil kritik ayarları değiştirebilir (ADB ile verilebilir). |
| 8 | **Tüm dosyalara erişim**<br>`android.permission.MANAGE_EXTERNAL_STORAGE` | Özel erişim (Ayarlar) | Telefondaki neredeyse tüm dosyalara erişir. Dosya yöneticisi dışındaki uygulamalarda şüphelidir. |
| 8 | **Sistem günlüklerini okuma**<br>`android.permission.READ_LOGS` | Sistem | Diğer uygulamaların günlük (log) kayıtlarını okuyabilir; içlerinde hassas veri olabilir. |
| 8 | **Diğer uygulamaların üzerinde gösterme (overlay)**<br>`android.permission.SYSTEM_ALERT_WINDOW` | Özel erişim (Ayarlar) | Başka uygulamaların üstüne pencere çizebilir. Bankacılık trojanları banka uygulamasının üstüne sahte giriş ekranı (overlay) koyarak şifreni çalar. |
| 7 | **Sistem durumu dökümü**<br>`android.permission.DUMP` | Sistem | Sistem servislerinin iç durumunu okur. |
| 7 | **Uygulama yükleme isteği**<br>`android.permission.REQUEST_INSTALL_PACKAGES` | Özel erişim (Ayarlar) | Başka APK'lar indirip kurulum başlatabilir. 'Dropper' zararlılar asıl zararlıyı sonradan böyle indirir. |
| 6 | **Kullanım istatistikleri**<br>`android.permission.PACKAGE_USAGE_STATS` | Özel erişim (Ayarlar) | Hangi uygulamayı ne zaman, ne kadar kullandığını görür; ön plandaki uygulamayı tespit edip overlay saldırısı zamanlamak için kullanılır. |
| 6 | **Depolamaya yazma**<br>`android.permission.WRITE_EXTERNAL_STORAGE` | Tehlikeli (sorulur) | Paylaşılan depolamadaki dosyaları değiştirebilir/silebilir. |
| 4 | **Pil optimizasyonunu atlama**<br>`android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` | Normal | Sistemin onu uyutmasını engelleyerek sürekli arka planda çalışabilir. |
| 2 | **Ön plan servisi**<br>`android.permission.FOREGROUND_SERVICE` | Normal | Bildirimle sürekli çalışan servis başlatabilir. |
| 1 | **İnternet erişimi**<br>`android.permission.INTERNET` | Normal | İnternete bağlanabilir. Tek başına zararsız ama topladığı veriyi dışarı göndermenin yoludur. |
| 1 | **Uykuyu engelleme**<br>`android.permission.WAKE_LOCK` | Normal | Ekran kapalıyken işlemciyi uyanık tutabilir. |
| 1 | **SET_ALARM**<br>`com.android.alarm.permission.SET_ALARM` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 0 | **Ağ durumunu görme**<br>`android.permission.ACCESS_NETWORK_STATE` | Normal | Bağlantı olup olmadığını görür. |
| 0 | **Titreşim**<br>`android.permission.VIBRATE` | Normal | Telefonu titretebilir. |

## 👁️ İzleyiciler (0)

✅ Bilinen izleyici SDK bulunmadı.

## 🌐 Ağ

**5 alan adı**, 0 şifresiz HTTP adresi.

<details><summary>Alan adları</summary>

- `f-droid.org`
- `github.com`
- `termux.dev`
- `wiki.termux.com`
- `www.reddit.com`
</details>


## ✍️ İmza sertifikası

- **C=UK, ST=ORG, L=ORG, O=fdroid.org, OU=FDroid, CN=FDroid** · RSA 2048 bit · SHA256withRSA · SHA-256 `228fb2cfe90831c1499ec3ccaf61e96e8e1ce70766b9474672ce427334d41c42`

---
*AlperDroid v1.0.0 · 2026-12-15T14:37:38 · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*
