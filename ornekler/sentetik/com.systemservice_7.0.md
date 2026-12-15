# 🛡️ AlperDroid Raporu: System Service

> 🔴 **KARAR: TEHLİKELİ** · Kritik bulgular: Bankacılık trojanı kalıbı: Erişilebilirlik + SMS okuma + İnternet; Bilinen stalkerware: TheTruthSpy

| Karne | Puan | Not | Yorum |
|---|---|---|---|
| 🔒 Gizlilik | **19/100** | **FF** | Kaldı. Bu uygulama verine/cihazına tehdit oluşturuyor. |
| 🛡️ Güvenlik | **7/100** | **FF** | Kaldı. Bu uygulama verine/cihazına tehdit oluşturuyor. |

**Bulgular:** 🟥 KRİTİK: 2 · 🔴 YÜKSEK: 20 · 🟠 ORTA: 19 · 🔵 DÜŞÜK: 15 · ⚪ BİLGİ: 3

## 📦 Uygulama

| Alan | Değer |
|---|---|
| Paket | `com.systemservice` |
| Sürüm | 7.0 (kod 7) |
| Dosya | alperdroid_ornek_casus.apk |
| Boyut | 0.0 MB |
| SHA-256 | `f84df258281eac9d4cbb5782fab62f0169925c4ea4899f3e159d7deb5e6a1b63` |
| Android | min Android 4.4 (API 19) · hedef Android 5.1 (API 22) |
| İmza | v1 |
| İçerik | 19 izin · 8 bileşen · 1 DEX · 9 sınıf |
| Çerçeve | — |
| VirusTotal | [hash ile ara](https://www.virustotal.com/gui/file/f84df258281eac9d4cbb5782fab62f0169925c4ea4899f3e159d7deb5e6a1b63) |

## 🔎 Bulgular (59)

### 🟥 KRİTİK · Bankacılık trojanı kalıbı: Erişilebilirlik + SMS okuma + İnternet

Uygulama hem ekrandaki her şeyi okuyup kontrol edebiliyor, hem SMS doğrulama kodlarını görebiliyor, hem de internete veri gönderebiliyor. Anatsa, Cerberus, Hook, Ermac gibi bankacılık trojanlarının birebir izin profili.

**➜ Öneri:** Bu uygulamayı derhal kaldırın; kaldırılmıyorsa Güvenli Mod'da başlatıp kaldırın, sonra banka şifrelerinizi değiştirin.

<details><summary>Kanıt</summary>

```
erisilebilirlik
internet
sms_okuma
```
</details>

### 🟥 KRİTİK · Bilinen stalkerware: TheTruthSpy

Bu uygulama, kişileri gizlice izlemek için kullanılan 'TheTruthSpy' stalkerware ailesiyle eşleşiyor (diğer adları: Copy9, InoSPy, ExactSpy, FoneTracker, GuestSpy). Mesajlarınızı, aramalarınızı, konumunuzu ve fotoğraflarınızı üçüncü bir kişiye gönderebilir.

**➜ Öneri:** Kaldırmadan önce güvenliğinizi düşünün: kaldırma işlemi kuran kişiye bildirilebilir. Güvendiğiniz biriyle veya destek hattıyla (ALO 183, KADES uygulaması, acil durumda 112) planlayın; sonra uygulamayı kaldırın, Google hesabı ve iCloud şifrelerinizi değiştirin.

<details><summary>Kanıt</summary>

```
paket adı: com.systemservice
protocol-a.thetruthspy.com
```
</details>

### 🔴 YÜKSEK · Erişilebilirlik + Diğer uygulamaların üzerinde gösterme (overlay)

Bu ikili, banka uygulaması açıldığında üstüne sahte giriş ekranı koyup yazdıklarınızı çalmak için kullanılır.

**➜ Öneri:** Uygulamanın bu iki yetkiye gerçekten ihtiyacı olup olmadığını sorgulayın; yoksa kaldırın.

<details><summary>Kanıt</summary>

```
erisilebilirlik
overlay
```
</details>

### 🔴 YÜKSEK · Şüpheli sunucu altyapısı: Telegram Bot API

Uygulama Telegram Bot API'sine istek atıyor. Bankacılık trojanları ve casus yazılımlar çalınan SMS, kod ve ekran görüntülerini Telegram botuna gönderir.

**➜ Öneri:** Adresleri VirusTotal/URLhaus'ta sorgulayın; uygulamanın bu altyapıya neden bağlandığını sorgulayın.

<details><summary>Kanıt</summary>

```
api.telegram.org/bot
```
</details>

### 🔴 YÜKSEK · Şüpheli sunucu altyapısı: Dinamik DNS (DuckDNS)

DuckDNS dinamik DNS adresi. Ucuz/ücretsiz dinamik DNS'ler RAT ve trojan C2 sunucularında çok yaygındır.

**➜ Öneri:** Adresleri VirusTotal/URLhaus'ta sorgulayın; uygulamanın bu altyapıya neden bağlandığını sorgulayın.

<details><summary>Kanıt</summary>

```
casus-ornek.duckdns.org
```
</details>

### 🔴 YÜKSEK · Şüpheli sunucu altyapısı: Zararlı panel yolu

Bilinen bot/panel uç noktası adı (gate.php, inject.php). Bankacılık trojanı panellerinin klasik deseni.

**➜ Öneri:** Adresleri VirusTotal/URLhaus'ta sorgulayın; uygulamanın bu altyapıya neden bağlandığını sorgulayın.

<details><summary>Kanıt</summary>

```
/gate.php
```
</details>

### 🔴 YÜKSEK · Sistem uygulaması kılığı: 'System Service'

Uygulama kendini bir sistem bileşeni gibi adlandırıyor ama üretici/Google paketi değil. Stalkerware uygulamaları fark edilmemek için 'System Service', 'Sync Services', 'Wi-Fi' gibi adlar kullanır.

**➜ Öneri:** Ayarlar > Uygulamalar'da bu uygulamayı bulun; siz kurmadıysanız kaldırın.

<details><summary>Kanıt</summary>

```
etiket: System Service
paket: com.systemservice
```
</details>

### 🔴 YÜKSEK · Debug sertifikasıyla imzalı

APK, Android SDK'nın herkese açık 'Android Debug' anahtarıyla imzalanmış. Resmi mağaza sürümleri böyle imzalanmaz; bu APK yeniden paketlenmiş (repack) veya resmi olmayan bir derleme olabilir.

**➜ Öneri:** Uygulamayı resmi mağazadan kurun.

<details><summary>Kanıt</summary>

```
CN=Android Debug
```
</details>

### 🔴 YÜKSEK · Arka planda konum izni

Uygulama kapalıyken bile 7/24 konumunu takip edebilir. Gizli takip (stalkerware) uygulamalarının temel izinlerindendir.

**➜ Öneri:** Konumu 'Yalnızca uygulama kullanılırken' ve 'Yaklaşık' olarak verin; arka plan konumunu reddedin.

<details><summary>Kanıt</summary>

```
android.permission.ACCESS_BACKGROUND_LOCATION
```
</details>

### 🔴 YÜKSEK · SMS'leri okuma izni

Tüm SMS'lerini okuyabilir. Bankaların gönderdiği tek kullanımlık doğrulama kodları (OTP) dahil. Bankacılık trojanlarının 1 numaralı istediği izindir.

**➜ Öneri:** Bu uygulama bir SMS uygulaması değilse SMS izinlerini Ayarlar > Uygulamalar > İzinler'den kaldırın.

<details><summary>Kanıt</summary>

```
android.permission.READ_SMS
```
</details>

### 🔴 YÜKSEK · SMS okuma + İnternet: doğrulama kodları dışarı aktarılabilir

Uygulama SMS'lerini okuyabiliyor ve internete erişebiliyor. Bankaların gönderdiği OTP kodları sunucuya iletilebilir.

**➜ Öneri:** Bu bir SMS uygulaması değilse SMS izinlerini kaldırın.

<details><summary>Kanıt</summary>

```
internet
sms_okuma
```
</details>

### 🔴 YÜKSEK · Gözetim profili: konum + mikrofon + arama/SMS + rehber kombinasyonu

İzin profili, bir kişiyi gizlice izlemeye yarayan 'stalkerware' uygulamalarıyla örtüşüyor: arka planda konum, ortam dinleme, arama ve mesaj kayıtları.

**➜ Öneri:** Bu uygulamayı siz kurmadıysanız birisi telefonunuza erişip kurmuş olabilir. Kanıt için ekran görüntüsü alın, güvenilir birine danışın (Türkiye: ALO 183 / KADES), sonra kaldırın.

<details><summary>Kanıt</summary>

```
acilista_baslama
ACCESS_BACKGROUND_LOCATION
CAMERA
READ_CALL_LOG
READ_CONTACTS
READ_SMS
RECORD_AUDIO
```
</details>

### 🔴 YÜKSEK · Uygulama hata ayıklanabilir (debuggable=true)

Üretim sürümünde debuggable açık bırakılmış. USB/ADB erişimi olan biri uygulamanın içine girip verilerini okuyabilir, kodunu çalışırken değiştirebilir. Mağazadan gelen bir uygulamada olmamalı.

**➜ Öneri:** Geliştiriciyseniz release derlemesinde android:debuggable kaldırın. Kullanıcıysanız bu APK'nın resmi sürüm olduğundan emin olun.

<details><summary>Kanıt</summary>

```
android:debuggable=true
```
</details>

### 🔴 YÜKSEK · Çok eski hedef SDK (22): çalışma zamanı izin sistemini atlıyor

targetSdkVersion 23'ün altında olduğu için Android, 'tehlikeli' izinlerin TAMAMINI kurulumda tek seferde verir; kullanıcıya tek tek sorulmaz. Zararlılar bu yüzden bilerek eski SDK hedefler. Android 14+ bu uygulamaların kurulmasını engeller.

**➜ Öneri:** Bu APK'yı kurmayın; güncel sürümünü resmi mağazadan arayın.

<details><summary>Kanıt</summary>

```
targetSdkVersion=22 (Android 5.1)
```
</details>

### 🔴 YÜKSEK · Erişilebilirlik servisi tanımlıyor

Uygulama bir erişilebilirlik servisi içeriyor. Etkinleştirilirse ekrandaki her şeyi okuyabilir, sizin yerinize dokunabilir ve kendine izin verebilir. Android'in en güçlü ve en çok kötüye kullanılan yetkisidir.

**➜ Öneri:** Erişilebilirlik iznini YALNIZCA gerçekten engelli erişimi aracı olan, güvendiğiniz uygulamalara verin. Ayarlar > Erişilebilirlik > İndirilen uygulamalar'dan kapatın.

<details><summary>Kanıt</summary>

```
com.systemservice.Erisim
```
</details>

### 🔴 YÜKSEK · Cihaz yöneticisi alıcısı tanımlıyor

Etkinleştirilirse ekranı kilitleyebilir, şifreyi değiştirebilir, cihazı sıfırlayabilir ve kaldırılmayı zorlaştırabilir.

**➜ Öneri:** Ayarlar > Güvenlik > Cihaz yöneticisi uygulamaları'ndan yetkiyi kaldırın.

<details><summary>Kanıt</summary>

```
com.systemservice.Yonetici
```
</details>

### 🔴 YÜKSEK · SMS'leri varsayılan uygulamadan ÖNCE yakalıyor (öncelik ≥ 999)

Gelen SMS alıcısı en yüksek öncelikle kaydedilmiş: mesajları mesajlaşma uygulamasından önce görüp eski Android'lerde gizleyebilir. Banka OTP kodlarını çalan zararlıların klasik yöntemi.

**➜ Öneri:** Bu bir SMS/güvenlik uygulaması değilse kaldırın.

<details><summary>Kanıt</summary>

```
.SmsAlici (öncelik 999)
```
</details>

### 🔴 YÜKSEK · Cihaz yöneticisi + Erişilebilirlik: kaldırılması zor zararlı kalıbı

Cihaz yöneticisi yetkisi uygulamanın kaldırılmasını engeller; erişilebilirlik ise kullanıcı ayarlara gidince ekranı geri atabilir. Fidye yazılımları ve trojanlar bu ikiliyi kullanır.

**➜ Öneri:** Güvenli Mod'da başlatın, cihaz yöneticisi yetkisini kaldırın ve uygulamayı silin.

<details><summary>Kanıt</summary>

```
cihaz_yoneticisi
erisilebilirlik
```
</details>

### 🔴 YÜKSEK · Gelen SMS'i gizleme (abortBroadcast)

Yayın iptali: eski Android'lerde gelen SMS'i kullanıcıdan gizlemek için kullanılır.

<details><summary>Kanıt</summary>

```
Landroid/content/BroadcastReceiver;.abortBroadcast
```
</details>

### 🔴 YÜKSEK · Erişilebilirlik ile otomatik eylem/dokunma

Erişilebilirlik ile GERİ/ANA EKRAN/BİLDİRİMLER gibi küresel eylemleri kendisi tetikliyor (kullanıcıyı ayarlardan uzaklaştırma, kaldırmayı engelleme).

**➜ Öneri:** Erişilebilirlik iznini bu uygulamaya vermeyin.

<details><summary>Kanıt</summary>

```
Landroid/accessibilityservice/AccessibilityService;.performGlobalAction
```
</details>

### 🔴 YÜKSEK · Güvenli sistem ayarlarını yazma

Güvenli sistem ayarlarını değiştirmeye çalışıyor (ör. erişilebilirliği kendi kendine açma).

**➜ Öneri:** WRITE_SECURE_SETTINGS iznini ADB ile vermeyin.

<details><summary>Kanıt</summary>

```
Landroid/provider/Settings$Secure;.putString
```
</details>

### 🔴 YÜKSEK · Ayrıcalıklı kabuk komutları (2)

Kodda root/ADB yetkisiyle çalıştırılan sistem komutları var: Kendine/başkasına izin verme (pm grant), Root yetkisiyle komut çalıştırma.

**➜ Öneri:** Root'lu cihazlarda bu uygulamaya süper kullanıcı (su) yetkisi vermeyin.

<details><summary>Kanıt</summary>

```
su -c
pm grant 
```
</details>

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

### 🟠 ORTA · Çalışma anında kod yükleme

Çalışma anında harici DEX/JAR kodu yüklüyor (DexClassLoader). Mağaza denetiminden sonra zararlı kod indirmenin klasik yolu.

**➜ Öneri:** Mağaza dışından gelen ve sonradan kod indiren uygulamalara güvenmeyin.

<details><summary>Kanıt</summary>

```
Ldalvik/system/DexClassLoader;.<init>
```
</details>

### 🟠 ORTA · Cihazı kilitleme / şifre değiştirme

Cihaz ekranını kilitleyebiliyor.

**➜ Öneri:** Cihaz yöneticisi yetkisini vermeyin.

<details><summary>Kanıt</summary>

```
Landroid/app/admin/DevicePolicyManager;.lockNow
```
</details>

### 🟠 ORTA · Başka uygulamaların bildirimlerini silme

Başka uygulamaların bildirimlerini siliyor (banka bildirimlerini gizleme).

<details><summary>Kanıt</summary>

```
Landroid/service/notification/NotificationListenerService;.cancelNotification
```
</details>

### 🟠 ORTA · Hassas veritabanlarına doğrudan erişim

Kodda şu sistem içerik adreslerine doğrudan sorgu var: SMS veritabanına doğrudan erişim, Arama geçmişine doğrudan erişim.

**➜ Öneri:** Uygulamanın bu verilere neden eriştiğini sorgulayın.

<details><summary>Kanıt</summary>

```
content://sms
content://call_log
```
</details>

### 🟠 ORTA · İzinsiz dışa açık içerik sağlayıcı (1)

Diğer uygulamalar bu içerik sağlayıcılardan izin istemeden veri okuyup yazabilir; SQL enjeksiyonu veya dosya yolu geçişi (path traversal) açıkları sık görülür.

**➜ Öneri:** Geliştiriciyseniz android:exported="false" yapın veya readPermission/writePermission ile imza seviyesinde koruyun.

<details><summary>Kanıt</summary>

```
.Veri
```
</details>

### 🟠 ORTA · Son kullanılanlar listesinden gizlenen ekranlar

Bazı ekranlar 'son kullanılan uygulamalar' listesinde görünmeyecek şekilde ayarlanmış ve uygulamanın başlatıcı simgesi yok: kullanıcıdan saklanma davranışı.

**➜ Öneri:** Uygulamayı tanımıyorsanız kaldırın.

<details><summary>Kanıt</summary>

```
.Kurulum
```
</details>

### 🟠 ORTA · Başlatıcı (ana ekran) simgesi yok

Uygulamanın ana ekranda/uygulama çekmecesinde görünen bir simgesi yok. Eklenti, tema veya kütüphane olabilir; ancak stalkerware ve trojanlar da kurulduktan sonra görünmez olmak için simgesiz gelir.

**➜ Öneri:** Ayarlar > Uygulamalar listesinden bu uygulamayı bulup ne olduğunu doğrulayın.

<details><summary>Kanıt</summary>

```
com.systemservice
```
</details>

### 🟠 ORTA · Yalnızca v1 (JAR) imzası: Janus açığına açık (CVE-2017-13156)

Uygulama yalnızca eski v1 şemasıyla imzalanmış ve Android 5.0-8.0 cihazlara kurulabiliyor. Janus açığı sayesinde saldırgan imzayı bozmadan APK'ya kod ekleyebilir.

**➜ Öneri:** Geliştiriciyseniz v2/v3 imza şemalarını etkinleştirin (apksigner varsayılanı).

<details><summary>Kanıt</summary>

```
şemalar: v1
minSdk=19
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

### 🟠 ORTA · Gelen SMS'leri yakalama izni

Telefona gelen her SMS'i anında görebilir; doğrulama kodlarını çalmak için kullanılır.

**➜ Öneri:** Bu uygulama bir SMS uygulaması değilse SMS izinlerini Ayarlar > Uygulamalar > İzinler'den kaldırın.

<details><summary>Kanıt</summary>

```
android.permission.RECEIVE_SMS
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

### 🟠 ORTA · Bildirim erişimi + İnternet: bildirim içerikleri dışarı aktarılabilir

Tüm bildirimlerinizi (WhatsApp mesajları, banka kodları) okuyabilir ve internete gönderebilir.

**➜ Öneri:** Bildirim erişimini yalnızca akıllı saat/otomasyon gibi gerçekten ihtiyaç duyan uygulamalara verin.

<details><summary>Kanıt</summary>

```
bildirim_dinleyici
internet
```
</details>

### 🟠 ORTA · Casus yazılım terimleri (4)

Kodda gizli izleme yazılımlarında sık görülen terimler var (tuş kaydı, arama kaydı, simge gizleme...).

**➜ Öneri:** Uygulamayı siz kurmadıysanız kaldırın.

<details><summary>Kanıt</summary>

```
keylogger
call_recording
hide_app_icon
upload_sms
```
</details>

### 🟠 ORTA · Bildirim dinleyici servisi tanımlıyor

Etkinleştirilirse tüm bildirimlerinizi (mesaj içerikleri, banka kodları) okuyabilir ve silebilir.

**➜ Öneri:** Ayarlar > Bildirimler > Cihaz ve uygulama bildirimleri (Bildirim erişimi) bölümünden kapatın.

<details><summary>Kanıt</summary>

```
com.systemservice.Bildirim
```
</details>

### 🔵 DÜŞÜK · Şifresiz HTTP adresleri (2)

Kodda https yerine http:// ile başlayan adresler var. Bu adreslere giden veri ağdaki herkes tarafından okunabilir/değiştirilebilir.

**➜ Öneri:** Geliştiriciyseniz tüm uç noktaları HTTPS'e taşıyın.

<details><summary>Kanıt</summary>

```
http://casus-ornek.duckdns.org/gate.php
http://protocol-a.thetruthspy.com/api/upload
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

### 🔵 DÜŞÜK · Mikrofon kaydı

Ses kaydı yapıyor.

<details><summary>Kanıt</summary>

```
Landroid/media/MediaRecorder;.setAudioSource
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

### 🔵 DÜŞÜK · İzinsiz dışa açık yayın alıcısı (3)

Diğer uygulamalar bu alıcılara sahte yayın (broadcast) gönderebilir.

**➜ Öneri:** Geliştiriciyseniz sistem yayınları dışındaki alıcıları exported="false" yapın.

<details><summary>Kanıt</summary>

```
.Acilis
.SmsAlici
.Arama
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

### 🔵 DÜŞÜK · Kamera izni

Fotoğraf ve video çekebilir. Ön planda değilken kullanımı Android 9+ ile kısıtlıdır.

**➜ Öneri:** Kamerayı 'Her seferinde sor' olarak ayarlayın.

<details><summary>Kanıt</summary>

```
android.permission.CAMERA
```
</details>

### 🔵 DÜŞÜK · Giden aramaları yakalama izni

Aradığın numarayı görebilir, aramayı başka numaraya yönlendirebilir.

**➜ Öneri:** Arama uygulaması değilse arama/telefon izinlerini kapatın.

<details><summary>Kanıt</summary>

```
android.permission.PROCESS_OUTGOING_CALLS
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

### 🔵 DÜŞÜK · Uygulama verisi ADB ile yedeklenebilir (allowBackup)

allowBackup açık ve hedef SDK 31'in altında: telefona fiziksel erişimi olan biri 'adb backup' ile uygulamanın özel verilerini (oturum jetonları dahil) kopyalayabilir.

**➜ Öneri:** Geliştiriciyseniz android:allowBackup="false" yapın veya hassas dosyaları yedekten hariç tutun.

<details><summary>Kanıt</summary>

```
android:allowBackup=true
```
</details>

### ⚪ BİLGİ · Root tespiti yapıyor

Uygulama cihazın root'lu olup olmadığını kontrol ediyor. Bankacılık uygulamalarında koruma amaçlı normaldir; zararlılar ise root'lu cihazlarda yetki yükseltmek veya analizden kaçmak için kullanır.

<details><summary>Kanıt</summary>

```
/system/xbin/su
/system/bin/su
/sbin/su
```
</details>

### ⚪ BİLGİ · Telefon açılınca otomatik başlıyor

Uygulama cihaz açılışını dinliyor; hatırlatıcı/alarm uygulamalarında normaldir, zararlılar ise kalıcılık için kullanır.

<details><summary>Kanıt</summary>

```
.Acilis
```
</details>

### ⚪ BİLGİ · Çok eski Android sürümlerinde çalışabiliyor (minSdk 19)

Uygulama Android 4.4 gibi artık güvenlik güncellemesi almayan sürümlere kurulabiliyor.

**➜ Öneri:** Geliştiriciyseniz minSdk'yı yükseltmeyi değerlendirin.

<details><summary>Kanıt</summary>

```
minSdkVersion=19
```
</details>

## 🔑 İzinler (19)

| Risk | İzin | Koruma | Açıklama |
|---|---|---|---|
| 9 | **Arka planda konum**<br>`android.permission.ACCESS_BACKGROUND_LOCATION` | Tehlikeli (sorulur) | Uygulama kapalıyken bile 7/24 konumunu takip edebilir. Gizli takip (stalkerware) uygulamalarının temel izinlerindendir. |
| 9 | **SMS'leri okuma**<br>`android.permission.READ_SMS` | Tehlikeli (sorulur) | Tüm SMS'lerini okuyabilir. Bankaların gönderdiği tek kullanımlık doğrulama kodları (OTP) dahil. Bankacılık trojanlarının 1 numaralı istediği izindir. |
| 8 | **Arama geçmişini okuma**<br>`android.permission.READ_CALL_LOG` | Tehlikeli (sorulur) | Kimi, ne zaman, ne kadar süre aradığını görebilir. Stalkerware'in temel izinlerindendir. |
| 8 | **Gelen SMS'leri yakalama**<br>`android.permission.RECEIVE_SMS` | Tehlikeli (sorulur) | Telefona gelen her SMS'i anında görebilir; doğrulama kodlarını çalmak için kullanılır. |
| 8 | **Mikrofonla ses kaydı**<br>`android.permission.RECORD_AUDIO` | Tehlikeli (sorulur) | Ortam sesini ve konuşmalarını kaydedebilir. Casus yazılımlar ortam dinleme için kullanır. |
| 8 | **SMS gönderme**<br>`android.permission.SEND_SMS` | Tehlikeli (sorulur) | Senin adına, haberin olmadan SMS gönderebilir. Ücretli numaralara mesaj atıp fatura şişirmek veya rehberine zararlı link yaymak için kullanılır. |
| 8 | **Diğer uygulamaların üzerinde gösterme (overlay)**<br>`android.permission.SYSTEM_ALERT_WINDOW` | Özel erişim (Ayarlar) | Başka uygulamaların üstüne pencere çizebilir. Bankacılık trojanları banka uygulamasının üstüne sahte giriş ekranı (overlay) koyarak şifreni çalar. |
| 7 | **Hassas konum (GPS)**<br>`android.permission.ACCESS_FINE_LOCATION` | Tehlikeli (sorulur) | Bulunduğun yeri metre hassasiyetinde öğrenebilir. |
| 7 | **Kamera**<br>`android.permission.CAMERA` | Tehlikeli (sorulur) | Fotoğraf ve video çekebilir. Ön planda değilken kullanımı Android 9+ ile kısıtlıdır. |
| 7 | **Giden aramaları yakalama**<br>`android.permission.PROCESS_OUTGOING_CALLS` | Tehlikeli (sorulur) | Aradığın numarayı görebilir, aramayı başka numaraya yönlendirebilir. |
| 7 | **Rehberi okuma**<br>`android.permission.READ_CONTACTS` | Tehlikeli (sorulur) | Tüm kişilerini (isim, numara, e-posta) okuyabilir ve sunucuya yükleyebilir. |
| 6 | **Tüm uygulamaları listeleme**<br>`android.permission.QUERY_ALL_PACKAGES` | Normal | Telefonundaki tüm uygulamaların listesini görür. Bankacılık trojanları hangi bankayı kullandığını bu yolla öğrenir. Google Play bu izni kısıtlar. |
| 6 | **Depolamayı okuma**<br>`android.permission.READ_EXTERNAL_STORAGE` | Tehlikeli (sorulur) | Fotoğraflarını, belgelerini, indirdiklerini okuyabilir. |
| 5 | **Telefon durumu ve kimliği**<br>`android.permission.READ_PHONE_STATE` | Tehlikeli (sorulur) | Telefon numarası, operatör, arama durumu ve (eski sürümlerde) IMEI gibi cihaz kimliklerine erişir. |
| 4 | **Pil optimizasyonunu atlama**<br>`android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` | Normal | Sistemin onu uyutmasını engelleyerek sürekli arka planda çalışabilir. |
| 3 | **Açılışta başlama**<br>`android.permission.RECEIVE_BOOT_COMPLETED` | Normal | Telefon açılınca kendiliğinden çalışır. Kalıcılık için zararlıların hepsi kullanır. |
| 2 | **Ön plan servisi**<br>`android.permission.FOREGROUND_SERVICE` | Normal | Bildirimle sürekli çalışan servis başlatabilir. |
| 1 | **İnternet erişimi**<br>`android.permission.INTERNET` | Normal | İnternete bağlanabilir. Tek başına zararsız ama topladığı veriyi dışarı göndermenin yoludur. |
| 1 | **Uykuyu engelleme**<br>`android.permission.WAKE_LOCK` | Normal | Ekran kapalıyken işlemciyi uyanık tutabilir. |

## 👁️ İzleyiciler (0)

✅ Bilinen izleyici SDK bulunmadı.

## 🌐 Ağ

**3 alan adı**, 2 şifresiz HTTP adresi.

<details><summary>Alan adları</summary>

- `api.telegram.org`
- `casus-ornek.duckdns.org`
- `protocol-a.thetruthspy.com`
</details>


## ✍️ İmza sertifikası

- **CN=Android Debug, O=Android, C=US** · RSA 1024 bit · SHA256withRSA · SHA-256 `d48d8e747d8f1ccdd2c475beb27d41371a53b1a4a765bd2aa0541ac28f69e9de`

---
*AlperDroid v1.0.0 · 2026-12-15T14:37:49 · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*
