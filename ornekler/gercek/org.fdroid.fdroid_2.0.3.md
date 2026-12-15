# 🛡️ AlperDroid Raporu: F-Droid

> 🟢 **KARAR: GÜVENLİ** · Ciddi bir zararlı/casus göstergesi bulunmadı.

| Karne | Puan | Not | Yorum |
|---|---|---|---|
| 🔒 Gizlilik | **83/100** | **BB** | İyi. Birkaç noktaya dikkat. |
| 🛡️ Güvenlik | **80/100** | **BB** | İyi. Birkaç noktaya dikkat. |

**Bulgular:** 🟥 KRİTİK: 0 · 🔴 YÜKSEK: 0 · 🟠 ORTA: 4 · 🔵 DÜŞÜK: 15 · ⚪ BİLGİ: 3

## 📦 Uygulama

| Alan | Değer |
|---|---|
| Paket | `org.fdroid.fdroid` |
| Sürüm | 2.0.3 (kod 2000053) |
| Dosya | org.fdroid.fdroid.apk |
| Boyut | 12.2 MB |
| SHA-256 | `dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959` |
| Android | min Android 7.0 (API 24) · hedef Android 17 (API 37) |
| İmza | v1, v2, v3 |
| İçerik | 31 izin · 36 bileşen · 3 DEX · 24530 sınıf |
| Çerçeve | — |
| VirusTotal | [hash ile ara](https://www.virustotal.com/gui/file/dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959) |

## 🔎 Bulgular (22)

### 🟠 ORTA · Şifresiz (HTTP) trafiğe izin veriliyor

Uygulama şifresiz HTTP trafiğine izin veriyor. Aynı Wi-Fi ağındaki biri (kafe, otel, okul) trafiği okuyup değiştirebilir.

**➜ Öneri:** Geliştiriciyseniz usesCleartextTraffic="false" yapın, gerekiyorsa yalnızca belirli alan adlarına domain-config ile izin verin.

<details><summary>Kanıt</summary>

```
network_security_config: base-config cleartextTrafficPermitted=true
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

### 🟠 ORTA · Tüm dosyalara erişim izni

Telefondaki neredeyse tüm dosyalara erişir. Dosya yöneticisi dışındaki uygulamalarda şüphelidir.

**➜ Öneri:** Yalnızca seçtiğiniz fotoğraflara erişim verin (Android 14+ 'Seçili fotoğraflar').

<details><summary>Kanıt</summary>

```
android.permission.MANAGE_EXTERNAL_STORAGE
```
</details>

### 🟠 ORTA · Uygulama kurma isteği + İnternet + Açılışta başlama (dropper kalıbı)

İnternetten başka APK indirip kurdurabilir. 'Dropper' zararlılar masum görünür, asıl zararlıyı sonradan indirir.

**➜ Öneri:** Uygulama bir mağaza/güncelleyici değilse 'Bilinmeyen uygulamaları yükle' iznini kapatın.

<details><summary>Kanıt</summary>

```
acilista_baslama
REQUEST_INSTALL_PACKAGES
internet
```
</details>

### 🔵 DÜŞÜK · Şifresiz HTTP adresleri (9)

Kodda https yerine http:// ile başlayan adresler var. Bu adreslere giden veri ağdaki herkes tarafından okunabilir/değiştirilebilir.

**➜ Öneri:** Geliştiriciyseniz tüm uç noktaları HTTPS'e taşıyın.

<details><summary>Kanıt</summary>

```
http://logback.qos.ch/codes.html
http://logback.qos.ch/codes.html#1andOnly1
http://logback.qos.ch/codes.html#appender_order
http://logback.qos.ch/codes.html#layoutInsteadOfEncoder
http://logback.qos.ch/codes.html#missingRightParenthesis
http://logback.qos.ch/codes.html#sat_missing_integer_token
http://logback.qos.ch/codes.html#tbr_fnp_not_set
http://logback.qos.ch/manual/
http://wifi-not-enabled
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

### 🔵 DÜŞÜK · Kalıcı cihaz/SIM kimliklerini okuma

IMEI/cihaz kimliğini okuyor.

<details><summary>Kanıt</summary>

```
Landroid/telephony/TelephonyManager;.getDeviceId
```
</details>

### 🔵 DÜŞÜK · Panoyu okuma

Panoyu (kopyaladığın metni) okuyor.

<details><summary>Kanıt</summary>

```
Landroid/content/ClipboardManager;.getPrimaryClip
```
</details>

### 🔵 DÜŞÜK · Yüklü uygulamaları listeleme

Yüklü uygulamaları listeliyor.

<details><summary>Kanıt</summary>

```
Landroid/content/pm/PackageManager;.getInstalledPackages
```
</details>

### 🔵 DÜŞÜK · Uygulama kurulum oturumu başlatma

Başka bir uygulamanın kurulumunu başlatıyor (dropper davranışı olabilir).

<details><summary>Kanıt</summary>

```
Landroid/content/pm/PackageInstaller;.createSession
```
</details>

### 🔵 DÜŞÜK · Hata ayıklayıcı tespiti

Hata ayıklayıcı bağlı mı diye kontrol ediyor (analiz karşıtı).

<details><summary>Kanıt</summary>

```
Landroid/os/Debug;.isDebuggerConnected
```
</details>

### 🔵 DÜŞÜK · Zayıf imza algoritması: SHA1withRSA

Sertifika SHA-1/MD5 tabanlı imza kullanıyor. Eski uygulamalarda yaygındır (anahtar değiştirilemediği için); v2/v3 imza bloğu yine SHA-256 kullanıyorsa pratik risk düşüktür.

**➜ Öneri:** Geliştiriciyseniz APK İmza Şeması v3 ile anahtar döndürmeyi (key rotation) değerlendirin.

<details><summary>Kanıt</summary>

```
SHA1withRSA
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

### 🔵 DÜŞÜK · Uygulama yükleme isteği izni

Başka APK'lar indirip kurulum başlatabilir. 'Dropper' zararlılar asıl zararlıyı sonradan böyle indirir.

**➜ Öneri:** Ayarlar > Özel uygulama erişimi > Bilinmeyen uygulamaları yükle'den izni kaldırın.

<details><summary>Kanıt</summary>

```
android.permission.REQUEST_INSTALL_PACKAGES
```
</details>

### 🔵 DÜŞÜK · Tüm uygulamaları listeleme izni

Telefonundaki tüm uygulamaların listesini görür. Bankacılık trojanları hangi bankayı kullandığını bu yolla öğrenir. Google Play bu izni kısıtlar.

**➜ Öneri:** Bu özel izni Ayarlar > Uygulamalar > Özel uygulama erişimi'nden kapatın.

<details><summary>Kanıt</summary>

```
android.permission.QUERY_ALL_PACKAGES
```
</details>

### 🔵 DÜŞÜK · Depolamayı okuma izni

Fotoğraflarını, belgelerini, indirdiklerini okuyabilir.

**➜ Öneri:** Yalnızca seçtiğiniz fotoğraflara erişim verin (Android 14+ 'Seçili fotoğraflar').

<details><summary>Kanıt</summary>

```
android.permission.READ_EXTERNAL_STORAGE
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

### 🔵 DÜŞÜK · 1 izleyici SDK tespit edildi (0 reklam)

Uygulamaya gömülü üçüncü taraf izleme kütüphaneleri, ne yaptığını, cihaz kimliklerini ve bazen konumunu bu şirketlerin sunucularına gönderir.

**➜ Öneri:** Ayarlar > Google > Reklamlar > 'Reklam kimliğini sil' yapın; mümkünse izleyicisiz alternatif (F-Droid) uygulamaları tercih edin. Özel DNS (ör. dns.adguard-dns.com) izleyicileri azaltır.

<details><summary>Kanıt</summary>

```
ACRA
```
</details>

### ⚪ BİLGİ · Dışa açık etkinlik (3)

Diğer uygulamalar ve web bağlantıları bu ekranları doğrudan açabilir (derin bağlantılar, paylaşım hedefleri). Genellikle normaldir; girdileri doğrulanmalıdır.

**➜ Öneri:** Geliştiriciyseniz dışa açık etkinliklerin gelen Intent verisini doğruladığından emin olun.

<details><summary>Kanıt</summary>

```
org.fdroid.ui.panic.PanicActivity
org.fdroid.ui.panic.PanicResponderActivity
org.fdroid.MainActivity
```
</details>

### ⚪ BİLGİ · İzleyici: ACRA

Kategori: Çökme raporlama. Uygulama kullanımını ölçer.

<details><summary>Kanıt</summary>

```
org.acra.ACRA
```
</details>

### ⚪ BİLGİ · Telefon açılınca otomatik başlıyor

Uygulama cihaz açılışını dinliyor; hatırlatıcı/alarm uygulamalarında normaldir, zararlılar ise kalıcılık için kullanır.

<details><summary>Kanıt</summary>

```
androidx.work.impl.background.systemalarm.RescheduleReceiver
```
</details>

## 🔑 İzinler (31)

| Risk | İzin | Koruma | Açıklama |
|---|---|---|---|
| 8 | **Tüm dosyalara erişim**<br>`android.permission.MANAGE_EXTERNAL_STORAGE` | Özel erişim (Ayarlar) | Telefondaki neredeyse tüm dosyalara erişir. Dosya yöneticisi dışındaki uygulamalarda şüphelidir. |
| 7 | **Kamera**<br>`android.permission.CAMERA` | Tehlikeli (sorulur) | Fotoğraf ve video çekebilir. Ön planda değilken kullanımı Android 9+ ile kısıtlıdır. |
| 7 | **Uygulama yükleme isteği**<br>`android.permission.REQUEST_INSTALL_PACKAGES` | Özel erişim (Ayarlar) | Başka APK'lar indirip kurulum başlatabilir. 'Dropper' zararlılar asıl zararlıyı sonradan böyle indirir. |
| 6 | **Tüm uygulamaları listeleme**<br>`android.permission.QUERY_ALL_PACKAGES` | Normal | Telefonundaki tüm uygulamaların listesini görür. Bankacılık trojanları hangi bankayı kullandığını bu yolla öğrenir. Google Play bu izni kısıtlar. |
| 6 | **Depolamayı okuma**<br>`android.permission.READ_EXTERNAL_STORAGE` | Tehlikeli (sorulur) | Fotoğraflarını, belgelerini, indirdiklerini okuyabilir. |
| 6 | **Depolamaya yazma**<br>`android.permission.WRITE_EXTERNAL_STORAGE` | Tehlikeli (sorulur) | Paylaşılan depolamadaki dosyaları değiştirebilir/silebilir. |
| 5 | **Yaklaşık konum**<br>`android.permission.ACCESS_COARSE_LOCATION` | Tehlikeli (sorulur) | Baz istasyonu/Wi-Fi ile semt düzeyinde konumunu öğrenebilir. |
| 5 | **Sistem ayarlarını değiştirme**<br>`android.permission.WRITE_SETTINGS` | Özel erişim (Ayarlar) | Parlaklık, zil sesi gibi sistem ayarlarını değiştirebilir. |
| 4 | **Bluetooth taraması**<br>`android.permission.BLUETOOTH_SCAN` | Tehlikeli (sorulur) | Yakındaki Bluetooth cihazlarını tarar (konum çıkarımı mümkün). |
| 4 | **Uygulama silme isteği**<br>`android.permission.REQUEST_DELETE_PACKAGES` | Normal | Başka uygulamaları kaldırma isteği başlatabilir (antivirüsü kaldırmaya çalışma). |
| 3 | **Yerel ağ erişimi**<br>`android.permission.ACCESS_LOCAL_NETWORK` | Tehlikeli (sorulur) | Ev/ofis ağındaki diğer cihazlara bağlanabilir. |
| 3 | **Bluetooth yayını**<br>`android.permission.BLUETOOTH_ADVERTISE` | Tehlikeli (sorulur) | Cihazını yakındaki cihazlara görünür yapar. |
| 3 | **Bluetooth bağlantısı**<br>`android.permission.BLUETOOTH_CONNECT` | Tehlikeli (sorulur) | Eşleşmiş cihazlara bağlanır. |
| 3 | **Açılışta başlama**<br>`android.permission.RECEIVE_BOOT_COMPLETED` | Normal | Telefon açılınca kendiliğinden çalışır. Kalıcılık için zararlıların hepsi kullanır. |
| 3 | **Sessiz güncelleme**<br>`android.permission.UPDATE_PACKAGES_WITHOUT_USER_ACTION` | Normal | Kendi kurduğu uygulamaları sormadan güncelleyebilir (mağazalar). |
| 2 | **Bluetooth yönetimi**<br>`android.permission.BLUETOOTH_ADMIN` | Normal | Bluetooth taraması ve eşleştirme yapabilir. |
| 2 | **Ağ ayarlarını değiştirme**<br>`android.permission.CHANGE_NETWORK_STATE` | Normal | Ağ bağlantı durumunu değiştirebilir. |
| 2 | **Wi-Fi çoklu yayın**<br>`android.permission.CHANGE_WIFI_MULTICAST_STATE` | Normal | Yerel ağdaki cihazları keşfetmek için çoklu yayın paketlerini alabilir. |
| 2 | **Wi-Fi'yi değiştirme**<br>`android.permission.CHANGE_WIFI_STATE` | Normal | Wi-Fi'yi açıp kapatabilir, ağlara bağlanabilir. |
| 2 | **Güncelleme sahipliği**<br>`android.permission.ENFORCE_UPDATE_OWNERSHIP` | Normal | Başka mağazanın uygulamayı güncellemesini engeller. |
| 2 | **Ön plan servisi**<br>`android.permission.FOREGROUND_SERVICE` | Normal | Bildirimle sürekli çalışan servis başlatabilir. |
| 2 | **Bağlı cihaz servisi**<br>`android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE` | Normal | Bağlı cihazlar için ön plan servisi. |
| 2 | **Veri eşitleme servisi**<br>`android.permission.FOREGROUND_SERVICE_DATA_SYNC` | Normal | Arka planda veri eşitleme servisi çalıştırır. |
| 1 | **Wi-Fi bilgisi**<br>`android.permission.ACCESS_WIFI_STATE` | Normal | Bağlı olduğun Wi-Fi ağını görür (konum çıkarımı için kullanılabilir). |
| 1 | **Bluetooth**<br>`android.permission.BLUETOOTH` | Normal | Eşleşmiş Bluetooth cihazlarıyla iletişim kurar. |
| 1 | **İnternet erişimi**<br>`android.permission.INTERNET` | Normal | İnternete bağlanabilir. Tek başına zararsız ama topladığı veriyi dışarı göndermenin yoludur. |
| 1 | **Bildirim gösterme**<br>`android.permission.POST_NOTIFICATIONS` | Tehlikeli (sorulur) | Bildirim gönderebilir (Android 13+ sorulur). |
| 1 | **Uykuyu engelleme**<br>`android.permission.WAKE_LOCK` | Normal | Ekran kapalıyken işlemciyi uyanık tutabilir. |
| 1 | **UPDATE_REPOS**<br>`org.fdroid.fdroid.permission.UPDATE_REPOS` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 0 | **Ağ durumunu görme**<br>`android.permission.ACCESS_NETWORK_STATE` | Normal | Bağlantı olup olmadığını görür. |
| 0 | **DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION**<br>`org.fdroid.fdroid.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | İmza/Bağlama | Uygulamanın kendi iç izni (zararsız). |

## 👁️ İzleyiciler (1)

| İzleyici | Kategori | Eşleşen sınıf |
|---|---|---|
| [ACRA](https://www.acra.ch/) | Çökme raporlama | `org.acra.ACRA` |

## 🌐 Ağ

**51 alan adı**, 9 şifresiz HTTP adresi.

<details><summary>Alan adları</summary>

- `127.0.0.1`
- `4everland.io`
- `apt.izzysoft.de`
- `archive.newpipe.net`
- `briarproject.org`
- `dotsrccccbidkzg7oc7oj4ugxrlfbt64qebyunxbrgqhxiwj3nl6vcad.onion`
- `f-droid.org`
- `fdroid.link`
- `fdroid.tetaneutral.net`
- `fdroidorg6cooksyluodepej4erfctzk7rrjpjbbr6wx24jh3lqyfwyd.onion`
- `foobar.onion`
- `forum.f-droid.org`
- `ftp.agdsn.de`
- `ftp.fau.de`
- `ftp.gwdg.de`
- `ftp.lug.ro`
- `ftp.lysator.liu.se`
- `ftpfaudev4triw2vxiwzf4334e3mynz7osqgtozhbc77fixncqzbyoyd.onion`
- `github.com`
- `gitlab.com`
- `goo.gle`
- `guardianproject.info`
- `hosted.weblate.org`
- `ipfs.io`
- `keepandroidopen.org`
- `kotl.in`
- `ktor.io`
- `liberapay.com`
- `logback.qos.ch`
- `lysator7eknrfl47rlyxvgeamrv7ucefgrrlhk7rouv3sna25asetwid.onion`
- `microg.org`
- `mirror.cyberbits.eu`
- `mirror.eu.ossplanet.net`
- `mirror.fcix.net`
- `mirror.freedif.org`
- `mirror.init7.net`
- `mirror.kumi.systems`
- `mirror.level66.services`
- `mirror.ossplanet.net`
- `mirror.ossplanetnyou5xifr6liw5vhzwc2g2fmmlohza25wwgnnaw65ytfsad.onion`
- `mirrors.chroot.ro`
- `mirrors.dotsrc.org`
- `mirrors.hostico.ro`
- `my.imaginary.gateway`
- `newpipe.net`
- `opencollective.com`
- `opencolo.mm.fcix.net`
- `plug-mirror.rcac.purdue.edu`
- `spdx.org`
- `wifi-not-enabled`
- `youtrack.jetbrains.com`
</details>


## ✍️ İmza sertifikası

- **C=UK, ST=Unknown, L=Wetherby, O=Unknown, OU=Unknown, CN=Ciaran Gultnieks** · RSA 2048 bit · SHA1withRSA · SHA-256 `43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab`

---
*AlperDroid v1.0.0 · 2026-12-15T14:37:39 · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*
