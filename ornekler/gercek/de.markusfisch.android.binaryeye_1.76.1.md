# 🛡️ AlperDroid Raporu: Binary Eye

> 🟢 **KARAR: GÜVENLİ** · Ciddi bir zararlı/casus göstergesi bulunmadı.

| Karne | Puan | Not | Yorum |
|---|---|---|---|
| 🔒 Gizlilik | **92/100** | **AA** | Örnek davranış. Gizliliğine ve güvenliğine saygılı. |
| 🛡️ Güvenlik | **94/100** | **AA** | Örnek davranış. Gizliliğine ve güvenliğine saygılı. |

**Bulgular:** 🟥 KRİTİK: 0 · 🔴 YÜKSEK: 0 · 🟠 ORTA: 1 · 🔵 DÜŞÜK: 4 · ⚪ BİLGİ: 3

## 📦 Uygulama

| Alan | Değer |
|---|---|
| Paket | `de.markusfisch.android.binaryeye` |
| Sürüm | 1.76.1 (kod 184) |
| Dosya | de.markusfisch.android.binaryeye.apk |
| Boyut | 7.2 MB |
| SHA-256 | `6995b9a4242ea54141ac0a31a8b933a764c84d64e45d6082a33d7d808fdabedb` |
| Android | min Android 5.0 (API 21) · hedef Android 17 (API 37) |
| İmza | v1, v2, v3 |
| İçerik | 12 izin · 19 bileşen · 1 DEX · 3041 sınıf |
| Çerçeve | — |
| VirusTotal | [hash ile ara](https://www.virustotal.com/gui/file/6995b9a4242ea54141ac0a31a8b933a764c84d64e45d6082a33d7d808fdabedb) |

## 🔎 Bulgular (8)

### 🟠 ORTA · Şifresiz (HTTP) trafiğe izin veriliyor

Uygulama şifresiz HTTP trafiğine izin veriyor. Aynı Wi-Fi ağındaki biri (kafe, otel, okul) trafiği okuyup değiştirebilir.

**➜ Öneri:** Geliştiriciyseniz usesCleartextTraffic="false" yapın, gerekiyorsa yalnızca belirli alan adlarına domain-config ile izin verin.

<details><summary>Kanıt</summary>

```
android:usesCleartextTraffic=true
```
</details>

### 🔵 DÜŞÜK · Şifresiz HTTP adresleri (2)

Kodda https yerine http:// ile başlayan adresler var. Bu adreslere giden veri ağdaki herkes tarafından okunabilir/değiştirilebilir.

**➜ Öneri:** Geliştiriciyseniz tüm uç noktaları HTTPS'e taşıyın.

<details><summary>Kanıt</summary>

```
http://markusfisch.de/BinaryEye
http://markusfisch.de/encode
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

### ⚪ BİLGİ · Dışa açık etkinlik (6)

Diğer uygulamalar ve web bağlantıları bu ekranları doğrudan açabilir (derin bağlantılar, paylaşım hedefleri). Genellikle normaldir; girdileri doğrulanmalıdır.

**➜ Öneri:** Geliştiriciyseniz dışa açık etkinliklerin gelen Intent verisini doğruladığından emin olun.

<details><summary>Kanıt</summary>

```
.activity.CameraActivity
.activity.PickActivity
.activity.WelcomeActivity
.activity.PreferencesActivity
.activity.HistoryActivity
.activity.EncodeActivity
```
</details>

### ⚪ BİLGİ · Hassas konum (GPS) izni

Bulunduğun yeri metre hassasiyetinde öğrenebilir. (Yalnızca Android API 28 ve altında istenir.)

**➜ Öneri:** Konumu 'Yalnızca uygulama kullanılırken' ve 'Yaklaşık' olarak verin; arka plan konumunu reddedin.

<details><summary>Kanıt</summary>

```
android.permission.ACCESS_FINE_LOCATION
```
</details>

### ⚪ BİLGİ · Depolamaya yazma izni

Paylaşılan depolamadaki dosyaları değiştirebilir/silebilir. (Yalnızca Android API 28 ve altında istenir.)

**➜ Öneri:** Yalnızca seçtiğiniz fotoğraflara erişim verin (Android 14+ 'Seçili fotoğraflar').

<details><summary>Kanıt</summary>

```
android.permission.WRITE_EXTERNAL_STORAGE
```
</details>

## 🔑 İzinler (12)

| Risk | İzin | Koruma | Açıklama |
|---|---|---|---|
| 7 | **Hassas konum (GPS)**<br>`android.permission.ACCESS_FINE_LOCATION` | Tehlikeli (sorulur) | Bulunduğun yeri metre hassasiyetinde öğrenebilir. |
| 7 | **Kamera**<br>`android.permission.CAMERA` | Tehlikeli (sorulur) | Fotoğraf ve video çekebilir. Ön planda değilken kullanımı Android 9+ ile kısıtlıdır. |
| 6 | **Depolamaya yazma**<br>`android.permission.WRITE_EXTERNAL_STORAGE` | Tehlikeli (sorulur) | Paylaşılan depolamadaki dosyaları değiştirebilir/silebilir. |
| 3 | **Yerel ağ erişimi**<br>`android.permission.ACCESS_LOCAL_NETWORK` | Tehlikeli (sorulur) | Ev/ofis ağındaki diğer cihazlara bağlanabilir. |
| 3 | **Bluetooth bağlantısı**<br>`android.permission.BLUETOOTH_CONNECT` | Tehlikeli (sorulur) | Eşleşmiş cihazlara bağlanır. |
| 2 | **Bluetooth yönetimi**<br>`android.permission.BLUETOOTH_ADMIN` | Normal | Bluetooth taraması ve eşleştirme yapabilir. |
| 2 | **Wi-Fi'yi değiştirme**<br>`android.permission.CHANGE_WIFI_STATE` | Normal | Wi-Fi'yi açıp kapatabilir, ağlara bağlanabilir. |
| 1 | **Wi-Fi bilgisi**<br>`android.permission.ACCESS_WIFI_STATE` | Normal | Bağlı olduğun Wi-Fi ağını görür (konum çıkarımı için kullanılabilir). |
| 1 | **Bluetooth**<br>`android.permission.BLUETOOTH` | Normal | Eşleşmiş Bluetooth cihazlarıyla iletişim kurar. |
| 1 | **İnternet erişimi**<br>`android.permission.INTERNET` | Normal | İnternete bağlanabilir. Tek başına zararsız ama topladığı veriyi dışarı göndermenin yoludur. |
| 0 | **Titreşim**<br>`android.permission.VIBRATE` | Normal | Telefonu titretebilir. |
| 0 | **DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION**<br>`de.markusfisch.android.binaryeye.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | İmza/Bağlama | Uygulamanın kendi iç izni (zararsız). |

## 👁️ İzleyiciler (0)

✅ Bilinen izleyici SDK bulunmadı.

## 🌐 Ağ

**4 alan adı**, 2 şifresiz HTTP adresi.

<details><summary>Alan adları</summary>

- `github.com`
- `markusfisch.de`
- `www.deutschepost.de`
- `www.google.com`
</details>


## ✍️ İmza sertifikası

- **C=UK, ST=ORG, L=ORG, O=fdroid.org, OU=FDroid, CN=FDroid** · RSA 2048 bit · SHA256withRSA · SHA-256 `9ecdbf0677dd50609c76c2ba05dbe362232327b10a1c37cd58722993d9fe5d57`

---
*AlperDroid v1.0.0 · 2026-12-15T14:37:41 · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*
