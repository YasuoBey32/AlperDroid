# 🛡️ AlperDroid Raporu: Telegram

> 🟡 **KARAR: DİKKAT** · Gizlilik 66/100, güvenlik 67/100.

| Karne | Puan | Not | Yorum |
|---|---|---|---|
| 🔒 Gizlilik | **66/100** | **CC** | Orta. Belirgin riskler var. |
| 🛡️ Güvenlik | **67/100** | **CC** | Orta. Belirgin riskler var. |

**Bulgular:** 🟥 KRİTİK: 0 · 🔴 YÜKSEK: 0 · 🟠 ORTA: 11 · 🔵 DÜŞÜK: 24 · ⚪ BİLGİ: 3

## 📦 Uygulama

| Alan | Değer |
|---|---|
| Paket | `org.telegram.messenger.web` |
| Sürüm | 13.4.6 (kod 74219) |
| Dosya | telegram.apk |
| Boyut | 93.6 MB |
| SHA-256 | `aea96bd8cbd9149009215cace1f98665e52b7d46967ca2e1a29e57967a241520` |
| Android | min Android 6.0 (API 23) · hedef Android 16 (API 36) |
| İmza | v1, v2 |
| İçerik | 73 izin · 95 bileşen · 4 DEX · 22385 sınıf |
| Çerçeve | — |
| VirusTotal | [hash ile ara](https://www.virustotal.com/gui/file/aea96bd8cbd9149009215cace1f98665e52b7d46967ca2e1a29e57967a241520) |

## 🔎 Bulgular (38)

### 🟠 ORTA · Şifresiz (HTTP) trafiğe izin veriliyor

Uygulama şifresiz HTTP trafiğine izin veriyor. Aynı Wi-Fi ağındaki biri (kafe, otel, okul) trafiği okuyup değiştirebilir.

**➜ Öneri:** Geliştiriciyseniz usesCleartextTraffic="false" yapın, gerekiyorsa yalnızca belirli alan adlarına domain-config ile izin verin.

<details><summary>Kanıt</summary>

```
android:usesCleartextTraffic=true
```
</details>

### 🟠 ORTA · Kod içinden SMS gönderimi

Kod içinden SMS gönderiyor.

**➜ Öneri:** SMS gönderme izninin gerekçesini sorgulayın; faturanızı kontrol edin.

<details><summary>Kanıt</summary>

```
Landroid/telephony/SmsManager;.sendTextMessage
```
</details>

### 🟠 ORTA · Ekran kaydı / yansıtma

Ekran kaydı/ekran görüntüsü yakalama başlatıyor. Ekranı sanal ekrana yansıtıyor (ekran akışı / VNC benzeri uzaktan izleme).

<details><summary>Kanıt</summary>

```
Landroid/media/projection/MediaProjection;.createVirtualDisplay
Landroid/media/projection/MediaProjectionManager;.createScreenCaptureIntent
```
</details>

### 🟠 ORTA · İzinsiz dışa açık içerik sağlayıcı (1)

Diğer uygulamalar bu içerik sağlayıcılardan izin istemeden veri okuyup yazabilir; SQL enjeksiyonu veya dosya yolu geçişi (path traversal) açıkları sık görülür.

**➜ Öneri:** Geliştiriciyseniz android:exported="false" yapın veya readPermission/writePermission ile imza seviyesinde koruyun.

<details><summary>Kanıt</summary>

```
org.telegram.messenger.voip.CallNotificationSoundProvider
```
</details>

### 🟠 ORTA · İzinsiz dışa açık servis (14)

Cihazdaki herhangi bir uygulama bu servisleri başlatabilir/bağlanabilir ve beklenmeyen işlemler tetikleyebilir.

**➜ Öneri:** Geliştiriciyseniz servisleri exported="false" yapın veya izinle koruyun.

<details><summary>Kanıt</summary>

```
org.telegram.messenger.GcmPushListenerService
org.telegram.messenger.GoogleVoiceClientService
org.telegram.messenger.SMSJobsNotification
org.telegram.messenger.AuthenticatorService
org.telegram.messenger.ContactsSyncAdapterService
org.telegram.messenger.BringAppForegroundService
org.telegram.messenger.NotificationsService
org.telegram.messenger.VideoEncodingService
org.telegram.ui.Stories.recorder.StoryUploadingService
org.telegram.messenger.ImportingService
```
</details>

### 🟠 ORTA · Arama geçmişini okuma izni

Kimi, ne zaman, ne kadar süre aradığını görebilir. Stalkerware'in temel izinlerindendir.

**➜ Öneri:** Arama uygulaması değilse arama/telefon izinlerini kapatın.

<details><summary>Kanıt</summary>

```
android.permission.READ_CALL_LOG
```
</details>

### 🟠 ORTA · Mikrofonla ses kaydı izni

Ortam sesini ve konuşmalarını kaydedebilir. Casus yazılımlar ortam dinleme için kullanır.

**➜ Öneri:** Mikrofonu 'Her seferinde sor' olarak ayarlayın; Android'in yeşil gösterge noktasını takip edin.

<details><summary>Kanıt</summary>

```
android.permission.RECORD_AUDIO
```
</details>

### 🟠 ORTA · SMS gönderme izni

Senin adına, haberin olmadan SMS gönderebilir. Ücretli numaralara mesaj atıp fatura şişirmek veya rehberine zararlı link yaymak için kullanılır.

**➜ Öneri:** Bu uygulama bir SMS uygulaması değilse SMS izinlerini Ayarlar > Uygulamalar > İzinler'den kaldırın.

<details><summary>Kanıt</summary>

```
android.permission.SEND_SMS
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

### 🟠 ORTA · SMS gönderme + İnternet + Açılışta başlama

Uzaktan komutla SMS gönderen (SMS solucanı / ücretli SMS) zararlıların tipik profili.

**➜ Öneri:** SMS gönderme izninin gerekçesini sorgulayın.

<details><summary>Kanıt</summary>

```
acilista_baslama
internet
sms_gonderme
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

### 🔵 DÜŞÜK · Şifresiz HTTP adresleri (15)

Kodda https yerine http:// ile başlayan adresler var. Bu adreslere giden veri ağdaki herkes tarafından okunabilir/değiştirilebilir.

**➜ Öneri:** Geliştiriciyseniz tüm uç noktaları HTTPS'e taşıyın.

<details><summary>Kanıt</summary>

```
http://dashif.org/guidelines/last-segment-number
http://dashif.org/guidelines/thumbnail_tile
http://dashif.org/guidelines/trickmode
http://dashif.org/thumbnail_tile
http://g.co/dev/packagevisibility
http://jmathtex.sourceforge.net
http://maps.google.com/maps?q=
http://maps.google.com/maps?saddr=%f,%f&daddr=%f,%f
http://maps.google.com/maps?saddr=&daddr=%f,%f
http://ns.google.com/photos/1.0/camera/
```
</details>

### 🔵 DÜŞÜK · Emülatör / Frida / Xposed tespiti (analiz karşıtı)

Uygulama emülatörde veya kanca araçları altında çalışıp çalışmadığını kontrol ediyor. Güvenlik odaklı uygulamalarda koruma, zararlılarda ise sandbox analizinden kaçma amaçlıdır.

<details><summary>Kanıt</summary>

```
goldfish
ranchu
genymotion
com.bluestacks
ro.kernel.qemu
qemu.hw.mainkeys
/dev/qemu_pipe
vbox86
```
</details>

### 🔵 DÜŞÜK · Bileşen/simge açıp kapatma

Kendi bileşenlerini açıp kapatıyor; başlatıcı simgesini gizlemek için kullanılabilir.

<details><summary>Kanıt</summary>

```
Landroid/content/pm/PackageManager;.setComponentEnabledSetting
```
</details>

### 🔵 DÜŞÜK · Mikrofon kaydı

Ses kaydı yapıyor. Ham mikrofon verisi kaydediyor.

<details><summary>Kanıt</summary>

```
Landroid/media/AudioRecord;.<init>
Landroid/media/MediaRecorder;.setAudioSource
```
</details>

### 🔵 DÜŞÜK · Kalıcı cihaz/SIM kimliklerini okuma

Telefon numaranı okuyor.

<details><summary>Kanıt</summary>

```
Landroid/telephony/TelephonyManager;.getLine1Number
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

### 🔵 DÜŞÜK · WebView JavaScript köprüsü

WebView'e JavaScript köprüsü ekliyor; güvenilmeyen sayfa yüklenirse uygulama kodu çağrılabilir.

**➜ Öneri:** Geliştiriciyseniz köprüyü yalnızca kendi alan adınızdaki sayfalara açın.

<details><summary>Kanıt</summary>

```
Landroid/webkit/WebView;.addJavascriptInterface
```
</details>

### 🔵 DÜŞÜK · Sürekli konum/Wi-Fi taraması

Sürekli konum güncellemesi istiyor.

<details><summary>Kanıt</summary>

```
Landroid/location/LocationManager;.requestLocationUpdates
```
</details>

### 🔵 DÜŞÜK · İzinsiz dışa açık yayın alıcısı (1)

Diğer uygulamalar bu alıcılara sahte yayın (broadcast) gönderebilir.

**➜ Öneri:** Geliştiriciyseniz sistem yayınları dışındaki alıcıları exported="false" yapın.

<details><summary>Kanıt</summary>

```
org.telegram.messenger.SmsReceiver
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

### 🔵 DÜŞÜK · Kısa RSA anahtarı (1024 bit)

2048 bitten kısa RSA anahtarları günümüz standartlarının altındadır.

**➜ Öneri:** Geliştiriciyseniz v3 anahtar döndürme ile 2048+ bitlik anahtara geçin.

<details><summary>Kanıt</summary>

```
RSA 1024
```
</details>

### 🔵 DÜŞÜK · Hassas konum (GPS) izni

Bulunduğun yeri metre hassasiyetinde öğrenebilir.

**➜ Öneri:** Konumu 'Yalnızca uygulama kullanılırken' ve 'Yaklaşık' olarak verin; arka plan konumunu reddedin.

<details><summary>Kanıt</summary>

```
android.permission.ACCESS_FINE_LOCATION
```
</details>

### 🔵 DÜŞÜK · Doğrudan arama yapma izni

Sana sormadan telefon araması başlatabilir (ücretli hatlar, USSD kodları).

**➜ Öneri:** Arama uygulaması değilse arama/telefon izinlerini kapatın.

<details><summary>Kanıt</summary>

```
android.permission.CALL_PHONE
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

### 🔵 DÜŞÜK · Rehberi okuma izni

Tüm kişilerini (isim, numara, e-posta) okuyabilir ve sunucuya yükleyebilir.

**➜ Öneri:** Rehber erişimi gerçekten gerekmiyorsa reddedin.

<details><summary>Kanıt</summary>

```
android.permission.READ_CONTACTS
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

### 🔵 DÜŞÜK · Ekran kaydı servisi izni

Ekranını kaydetmek/yansıtmak için ön plan servisi çalıştırabilir.

**➜ Öneri:** Yalnızca seçtiğiniz fotoğraflara erişim verin.

<details><summary>Kanıt</summary>

```
android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION
```
</details>

### 🔵 DÜŞÜK · Hesapları yönetme izni

Hesap ekleyip kaldırabilir (eski Android sürümleri).

**➜ Öneri:** Bu izne gerçekten ihtiyaç olup olmadığını sorgulayın.

<details><summary>Kanıt</summary>

```
android.permission.MANAGE_ACCOUNTS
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

### 🔵 DÜŞÜK · Rehberi değiştirme izni

Kişi ekleyebilir, silebilir, değiştirebilir.

**➜ Öneri:** Rehber erişimi gerçekten gerekmiyorsa reddedin.

<details><summary>Kanıt</summary>

```
android.permission.WRITE_CONTACTS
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

### 🔵 DÜŞÜK · Geniş kişisel veri erişimi (mikrofon, kamera, arama/rehber)

Uygulama birçok hassas veri kaynağına erişim istiyor. Mesajlaşma/arama uygulamalarında normaldir; arka plan konumu olmadığı için gözetim profiline tam uymuyor.

**➜ Öneri:** Her izni yalnızca ilgili özelliği kullanırken verin.

<details><summary>Kanıt</summary>

```
acilista_baslama
CAMERA
READ_CALL_LOG
READ_CONTACTS
RECORD_AUDIO
```
</details>

### 🔵 DÜŞÜK · Gömülü sır: Google API anahtarı (2)

Google API anahtarı gömülü. Firebase/Maps için normaldir ancak kısıtlanmamışsa kötüye kullanılabilir.

**➜ Öneri:** Google Cloud Console'da anahtarı paket adı + SHA-1 sertifika ve API kısıtlamasıyla sınırlayın.

<details><summary>Kanıt</summary>

```
AIza••••••••••••bvH8  [DEX dizesi]
AIza••••••••••••IR6k  [resources.arsc]
```
</details>

### ⚪ BİLGİ · Firebase Realtime Database adresi

Uygulama bir Firebase veritabanı kullanıyor. Güvenlik kuralları yanlış yapılandırılırsa ('.read': true) tüm kullanıcı verisi herkese açık olabilir.

**➜ Öneri:** Geliştiriciyseniz Firebase konsolunda kuralların kimlik doğrulama gerektirdiğini doğrulayın.

<details><summary>Kanıt</summary>

```
tmessages2.firebaseio.com
```
</details>

### ⚪ BİLGİ · Dışa açık etkinlik (8)

Diğer uygulamalar ve web bağlantıları bu ekranları doğrudan açabilir (derin bağlantılar, paylaşım hedefleri). Genellikle normaldir; girdileri doğrulanmalıdır.

**➜ Öneri:** Geliştiriciyseniz dışa açık etkinliklerin gelen Intent verisini doğruladığından emin olun.

<details><summary>Kanıt</summary>

```
org.telegram.messenger.GoogleVoiceClientActivity
org.telegram.ui.LaunchActivity
org.telegram.ui.ShareActivity
org.telegram.ui.ExternalActionActivity
org.telegram.ui.ChatsWidgetConfigActivity
org.telegram.ui.ContactsWidgetConfigActivity
org.telegram.messenger.OpenChatReceiver
org.telegram.messenger.OpenAttachedMenuBotReceiver
```
</details>

### ⚪ BİLGİ · Telefon açılınca otomatik başlıyor

Uygulama cihaz açılışını dinliyor; hatırlatıcı/alarm uygulamalarında normaldir, zararlılar ise kalıcılık için kullanır.

<details><summary>Kanıt</summary>

```
org.telegram.messenger.AppStartReceiver
```
</details>

## 🔑 İzinler (73)

| Risk | İzin | Koruma | Açıklama |
|---|---|---|---|
| 8 | **Arama geçmişini okuma**<br>`android.permission.READ_CALL_LOG` | Tehlikeli (sorulur) | Kimi, ne zaman, ne kadar süre aradığını görebilir. Stalkerware'in temel izinlerindendir. |
| 8 | **Mikrofonla ses kaydı**<br>`android.permission.RECORD_AUDIO` | Tehlikeli (sorulur) | Ortam sesini ve konuşmalarını kaydedebilir. Casus yazılımlar ortam dinleme için kullanır. |
| 8 | **SMS gönderme**<br>`android.permission.SEND_SMS` | Tehlikeli (sorulur) | Senin adına, haberin olmadan SMS gönderebilir. Ücretli numaralara mesaj atıp fatura şişirmek veya rehberine zararlı link yaymak için kullanılır. |
| 8 | **Diğer uygulamaların üzerinde gösterme (overlay)**<br>`android.permission.SYSTEM_ALERT_WINDOW` | Özel erişim (Ayarlar) | Başka uygulamaların üstüne pencere çizebilir. Bankacılık trojanları banka uygulamasının üstüne sahte giriş ekranı (overlay) koyarak şifreni çalar. |
| 7 | **Hassas konum (GPS)**<br>`android.permission.ACCESS_FINE_LOCATION` | Tehlikeli (sorulur) | Bulunduğun yeri metre hassasiyetinde öğrenebilir. |
| 7 | **Doğrudan arama yapma**<br>`android.permission.CALL_PHONE` | Tehlikeli (sorulur) | Sana sormadan telefon araması başlatabilir (ücretli hatlar, USSD kodları). |
| 7 | **Kamera**<br>`android.permission.CAMERA` | Tehlikeli (sorulur) | Fotoğraf ve video çekebilir. Ön planda değilken kullanımı Android 9+ ile kısıtlıdır. |
| 7 | **Rehberi okuma**<br>`android.permission.READ_CONTACTS` | Tehlikeli (sorulur) | Tüm kişilerini (isim, numara, e-posta) okuyabilir ve sunucuya yükleyebilir. |
| 7 | **Uygulama yükleme isteği**<br>`android.permission.REQUEST_INSTALL_PACKAGES` | Özel erişim (Ayarlar) | Başka APK'lar indirip kurulum başlatabilir. 'Dropper' zararlılar asıl zararlıyı sonradan böyle indirir. |
| 6 | **Ekran kaydı servisi**<br>`android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION` | Normal | Ekranını kaydetmek/yansıtmak için ön plan servisi çalıştırabilir. |
| 6 | **Hesapları yönetme**<br>`android.permission.MANAGE_ACCOUNTS` | Tehlikeli (sorulur) | Hesap ekleyip kaldırabilir (eski Android sürümleri). |
| 6 | **Depolamayı okuma**<br>`android.permission.READ_EXTERNAL_STORAGE` | Tehlikeli (sorulur) | Fotoğraflarını, belgelerini, indirdiklerini okuyabilir. |
| 6 | **Rehberi değiştirme**<br>`android.permission.WRITE_CONTACTS` | Tehlikeli (sorulur) | Kişi ekleyebilir, silebilir, değiştirebilir. |
| 6 | **Depolamaya yazma**<br>`android.permission.WRITE_EXTERNAL_STORAGE` | Tehlikeli (sorulur) | Paylaşılan depolamadaki dosyaları değiştirebilir/silebilir. |
| 5 | **Yaklaşık konum**<br>`android.permission.ACCESS_COARSE_LOCATION` | Tehlikeli (sorulur) | Baz istasyonu/Wi-Fi ile semt düzeyinde konumunu öğrenebilir. |
| 5 | **Fotoğraflardaki konum**<br>`android.permission.ACCESS_MEDIA_LOCATION` | Tehlikeli (sorulur) | Fotoğraflarının EXIF verisindeki çekim konumlarını okuyabilir. |
| 5 | **Hesap doğrulayıcı olma**<br>`android.permission.AUTHENTICATE_ACCOUNTS` | Tehlikeli (sorulur) | Hesap oluşturup parola saklayabilir (eski Android sürümleri). |
| 5 | **Arka planda mikrofon servisi**<br>`android.permission.FOREGROUND_SERVICE_MICROPHONE` | Normal | Mikrofonu ön plan servisinden (bildirimle) sürekli kullanabilir. |
| 5 | **Hesapları listeleme**<br>`android.permission.GET_ACCOUNTS` | Tehlikeli (sorulur) | Cihazdaki hesapları (Google e-postan, WhatsApp vb.) görebilir. |
| 5 | **Fotoğrafları okuma**<br>`android.permission.READ_MEDIA_IMAGES` | Tehlikeli (sorulur) | Galerideki tüm fotoğraflarına erişir. |
| 5 | **Videoları okuma**<br>`android.permission.READ_MEDIA_VIDEO` | Tehlikeli (sorulur) | Galerideki tüm videolarına erişir. |
| 5 | **Telefon numarasını okuma**<br>`android.permission.READ_PHONE_NUMBERS` | Tehlikeli (sorulur) | SIM kartındaki telefon numaranı okuyabilir. |
| 5 | **Telefon durumu ve kimliği**<br>`android.permission.READ_PHONE_STATE` | Tehlikeli (sorulur) | Telefon numarası, operatör, arama durumu ve (eski sürümlerde) IMEI gibi cihaz kimliklerine erişir. |
| 5 | **Profil kartını okuma**<br>`android.permission.READ_PROFILE` | Tehlikeli (sorulur) | Kendi kişi kartındaki bilgileri okuyabilir. |
| 4 | **Arka planda kamera servisi**<br>`android.permission.FOREGROUND_SERVICE_CAMERA` | Normal | Kamerayı ön plan servisinden (bildirimle) kullanabilir. |
| 4 | **Konum ön plan servisi**<br>`android.permission.FOREGROUND_SERVICE_LOCATION` | Normal | Konumu ön plan servisinden sürekli izleyebilir. |
| 4 | **READ_APP_BADGE**<br>`android.permission.READ_APP_BADGE` | Sistem | Veritabanında olmayan Android sistem izni. |
| 4 | **READ_CLIPBOARD**<br>`android.permission.READ_CLIPBOARD` | Sistem | Veritabanında olmayan Android sistem izni. |
| 4 | **Ses dosyalarını okuma**<br>`android.permission.READ_MEDIA_AUDIO` | Tehlikeli (sorulur) | Müzik ve ses kayıtlarına erişir. |
| 4 | **Tam ekran bildirim**<br>`android.permission.USE_FULL_SCREEN_INTENT` | Normal | Kilit ekranında tam ekran pencere açabilir (sahte arama/uyarı ekranı). |
| 3 | **Bluetooth bağlantısı**<br>`android.permission.BLUETOOTH_CONNECT` | Tehlikeli (sorulur) | Eşleşmiş cihazlara bağlanır. |
| 3 | **Arama ön plan servisi**<br>`android.permission.FOREGROUND_SERVICE_PHONE_CALL` | Normal | Arama sırasında çalışan servis. |
| 3 | **Açılışta başlama**<br>`android.permission.RECEIVE_BOOT_COMPLETED` | Normal | Telefon açılınca kendiliğinden çalışır. Kalıcılık için zararlıların hepsi kullanır. |
| 3 | **Google servis ayarları**<br>`com.google.android.providers.gsf.permission.READ_GSERVICES` | Normal | Google Services Framework kimliği gibi değerleri okur. |
| 2 | **Ön plan servisi**<br>`android.permission.FOREGROUND_SERVICE` | Normal | Bildirimle sürekli çalışan servis başlatabilir. |
| 2 | **Veri eşitleme servisi**<br>`android.permission.FOREGROUND_SERVICE_DATA_SYNC` | Normal | Arka planda veri eşitleme servisi çalıştırır. |
| 2 | **Mesajlaşma servisi**<br>`android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING` | Normal | Mesajlaşma için ön plan servisi. |
| 2 | **Kısayol ekleme**<br>`android.permission.INSTALL_SHORTCUT` | Normal | Ana ekrana kısayol ekler. |
| 2 | **Kendi aramalarını yönetme**<br>`android.permission.MANAGE_OWN_CALLS` | Normal | VoIP uygulamalarının kendi aramalarını sisteme tanıtması. |
| 2 | **Ses ayarları**<br>`android.permission.MODIFY_AUDIO_SETTINGS` | Normal | Ses seviyesini ve hoparlör yönlendirmesini değiştirir (aramayı sessize alma). |
| 2 | **Eşitleme ayarlarını değiştirme**<br>`android.permission.WRITE_SYNC_SETTINGS` | Normal | Eşitlemeyi açıp kapatır. |
| 2 | **Ana ekrana kısayol ekleme**<br>`com.android.launcher.permission.INSTALL_SHORTCUT` | Normal | Ana ekrana kısayol ekler (reklam kısayolları için kötüye kullanılabilir). |
| 2 | **Kısayol kaldırma**<br>`com.android.launcher.permission.UNINSTALL_SHORTCUT` | Normal | Ana ekrandan kısayol kaldırır. |
| 1 | **Wi-Fi bilgisi**<br>`android.permission.ACCESS_WIFI_STATE` | Normal | Bağlı olduğun Wi-Fi ağını görür (konum çıkarımı için kullanılabilir). |
| 1 | **Bluetooth**<br>`android.permission.BLUETOOTH` | Normal | Eşleşmiş Bluetooth cihazlarıyla iletişim kurar. |
| 1 | **Medya oynatma servisi**<br>`android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK` | Normal | Müzik/video çalma servisi. |
| 1 | **İnternet erişimi**<br>`android.permission.INTERNET` | Normal | İnternete bağlanabilir. Tek başına zararsız ama topladığı veriyi dışarı göndermenin yoludur. |
| 1 | **Bildirim gösterme**<br>`android.permission.POST_NOTIFICATIONS` | Tehlikeli (sorulur) | Bildirim gönderebilir (Android 13+ sorulur). |
| 1 | **Eşitleme ayarlarını okuma**<br>`android.permission.READ_SYNC_SETTINGS` | Normal | Hesap eşitleme ayarlarını görür. |
| 1 | **Biyometrik doğrulama**<br>`android.permission.USE_BIOMETRIC` | Normal | Parmak izi/yüz ile doğrulama ister (veriyi görmez). |
| 1 | **Parmak izi (eski)**<br>`android.permission.USE_FINGERPRINT` | Normal | Parmak izi ile doğrulama ister. |
| 1 | **Uykuyu engelleme**<br>`android.permission.WAKE_LOCK` | Normal | Ekran kapalıyken işlemciyi uyanık tutabilir. |
| 1 | **UPDATE_COUNT**<br>`com.anddoes.launcher.permission.UPDATE_COUNT` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **Uygulama içi satın alma**<br>`com.android.vending.BILLING` | Normal | Google Play üzerinden ödeme alır. |
| 1 | **Push bildirimi (FCM)**<br>`com.google.android.c2dm.permission.RECEIVE` | Normal | Firebase Cloud Messaging ile anlık bildirim alır. |
| 1 | **READ_SETTINGS**<br>`com.htc.launcher.permission.READ_SETTINGS` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **UPDATE_SHORTCUT**<br>`com.htc.launcher.permission.UPDATE_SHORTCUT` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **CHANGE_BADGE**<br>`com.huawei.android.launcher.permission.CHANGE_BADGE` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **READ_SETTINGS**<br>`com.huawei.android.launcher.permission.READ_SETTINGS` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **WRITE_SETTINGS**<br>`com.huawei.android.launcher.permission.WRITE_SETTINGS` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **UPDATE_BADGE**<br>`com.majeur.launcher.permission.UPDATE_BADGE` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **READ_SETTINGS**<br>`com.oppo.launcher.permission.READ_SETTINGS` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **WRITE_SETTINGS**<br>`com.oppo.launcher.permission.WRITE_SETTINGS` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **READ**<br>`com.sec.android.provider.badge.permission.READ` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **WRITE**<br>`com.sec.android.provider.badge.permission.WRITE` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **BROADCAST_BADGE**<br>`com.sonyericsson.home.permission.BROADCAST_BADGE` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **PROVIDER_INSERT_BADGE**<br>`com.sonymobile.home.permission.PROVIDER_INSERT_BADGE` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **BADGE_COUNT_READ**<br>`me.everything.badger.permission.BADGE_COUNT_READ` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **BADGE_COUNT_WRITE**<br>`me.everything.badger.permission.BADGE_COUNT_WRITE` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 1 | **MAPS_RECEIVE**<br>`org.telegram.messenger.web.permission.MAPS_RECEIVE` | Uygulama tanımlı | Üçüncü taraf (uygulama/üretici) tanımlı izin. |
| 0 | **Ağ durumunu görme**<br>`android.permission.ACCESS_NETWORK_STATE` | Normal | Bağlantı olup olmadığını görür. |
| 0 | **Titreşim**<br>`android.permission.VIBRATE` | Normal | Telefonu titretebilir. |
| 0 | **DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION**<br>`org.telegram.messenger.web.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | İmza/Bağlama | Uygulamanın kendi iç izni (zararsız). |

## 👁️ İzleyiciler (0)

✅ Bilinen izleyici SDK bulunmadı.

## 🌐 Ağ

**52 alan adı**, 15 şifresiz HTTP adresi.

<details><summary>Alan adları</summary>

- `accounts.google.com`
- `api.stripe.com`
- `api.twitch.tv`
- `attheme.org`
- `coub.com`
- `dashif.org`
- `default.url`
- `developer.apple.com`
- `developers.google.com`
- `dns.google.com`
- `fcmregistrations.googleapis.com`
- `firebase.google.com`
- `firebaseinstallations.googleapis.com`
- `fragment.com`
- `g.co`
- `github.com`
- `instagram.com`
- `jmathtex.sourceforge.net`
- `maps.google.com`
- `maps.googleapis`
- `maps.googleapis.com`
- `messenger.telegram.org`
- `mozilla.cloudflare-dns.com`
- `nft.fragment.com`
- `ns.google.com`
- `play.google.com`
- `player.vimeo.com`
- `promote.telegram.org`
- `static-maps`
- `stripe.com`
- `suggestqueries.google.com`
- `t`
- `t.me`
- `telegram.org`
- `tgb-playground.smart-glocal.com`
- `tgb.smart-glocal.com`
- `tmessages2.firebaseio.com`
- `toncenter.com`
- `tonviewer.com`
- `translate.googleapis.com`
- `twitter.com`
- `usher.ttvnw.net`
- `web.telegram.org`
- `www.aparat.com`
- `www.google.com`
- `www.instagram.com`
- `www.recaptcha.net`
- `www.youtube.com`
- `x`
- `youtrack.jetbrains.com`
- `youtube.com`
- `youtube.googleapis.com`
</details>

## 🗝️ Gömülü sırlar (2)

| Seviye | Tür | Değer (maskeli) |
|---|---|---|
| DÜŞÜK | Google API anahtarı | `AIza••••••••••••bvH8` |
| DÜŞÜK | Google API anahtarı | `AIza••••••••••••IR6k` |

## ✍️ İmza sertifikası

- **L=Saint-Petersburg, O=VK, OU=VK, CN=Nikolay Kudashov** · RSA 1024 bit · SHA1withRSA · SHA-256 `49c1522548ebacd46ce322b6fd47f6092bb745d0f88082145caf35e14dcc38e1`

---
*AlperDroid v1.0.0 · 2026-12-15T14:37:36 · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*
