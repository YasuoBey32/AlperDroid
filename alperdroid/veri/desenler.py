# -*- coding: utf-8 -*-
"""Gömülü sır, komuta-kontrol (C2) ve şüpheli davranış desenleri.

Bu dosyadaki desenler DEX dizeleri, resources.arsc dizeleri ve assets/ altındaki
metin dosyaları üzerinde çalışır. Her desen bir seviye, Türkçe açıklama ve somut
çözüm önerisi taşır.
"""
import re

# ---------------------------------------------------------------------------
# 1) GÖMÜLÜ SIRLAR  (ad, regex, seviye, açıklama, öneri)
# ---------------------------------------------------------------------------
SIR_DESENLERI = [
    ("Özel anahtar (PEM)", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", "KRİTİK",
     "Uygulamanın içine özel (gizli) bir kriptografik anahtar gömülmüş. APK'yı indiren herkes bu anahtarı alabilir.",
     "Özel anahtarı hemen iptal edin/yenileyin; anahtarları istemciye koymayın, sunucuda veya Android Keystore'da üretin."),
    ("AWS erişim anahtarı", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "YÜKSEK",
     "Amazon Web Services erişim anahtarı kimliği gömülü. Gizli anahtarla birlikteyse bulut hesabı ele geçirilebilir.",
     "Anahtarı IAM'den devre dışı bırakın; mobil istemci için Cognito gibi geçici kimlik mekanizması kullanın."),
    ("GitHub erişim jetonu", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b", "KRİTİK",
     "GitHub kişisel erişim jetonu gömülü; depolara yazma yetkisi verebilir.",
     "Jetonu GitHub ayarlarından hemen iptal edin ve git geçmişini temizleyin."),
    ("Slack jetonu", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "YÜKSEK",
     "Slack API jetonu gömülü; çalışma alanındaki mesajlar okunabilir.",
     "Jetonu iptal edin, sunucu tarafı bir ara katman kullanın."),
    ("Slack webhook", r"https://hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]+", "ORTA",
     "Slack gelen webhook adresi gömülü; herkes kanalınıza mesaj atabilir.",
     "Webhook'u yeniden oluşturun ve istemciye koymayın."),
    ("Discord webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+", "YÜKSEK",
     "Discord webhook adresi gömülü. Zararlılar çalınan veriyi Discord kanallarına bu yolla aktarır.",
     "Uygulama size aitse webhook'u silin; değilse bu uygulama veri sızdırıyor olabilir, kaldırın."),
    ("Telegram bot jetonu", r"\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b", "YÜKSEK",
     "Telegram bot jetonu gömülü. Casus yazılımlar ve bankacılık trojanları Telegram botlarını C2 (komuta) "
     "ve veri sızdırma kanalı olarak kullanır.",
     "Uygulamanın Telegram'a neden veri gönderdiğini sorgulayın; güvenmiyorsanız kaldırın."),
    ("Stripe gizli anahtarı", r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b", "KRİTİK",
     "Stripe canlı GİZLİ anahtarı gömülü: ödeme iadesi, müşteri verisi okuma yapılabilir.",
     "Anahtarı Stripe panelinden hemen döndürün; mobilde yalnızca publishable (pk_) anahtar kullanılır."),
    ("Google OAuth istemci sırrı", r"\bGOCSPX-[A-Za-z0-9_-]{28}\b", "YÜKSEK",
     "Google OAuth client secret gömülü.",
     "Sırrı Google Cloud Console'dan yenileyin; mobil istemciler PKCE kullanmalı, sır taşımamalı."),
    ("Firebase sunucu anahtarı (FCM)", r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}\b", "YÜKSEK",
     "Firebase Cloud Messaging eski sunucu anahtarı gömülü: herkes tüm kullanıcılara bildirim gönderebilir.",
     "Anahtarı iptal edin ve HTTP v1 API'ye (sunucu tarafı hizmet hesabı) geçin."),
    ("OpenAI API anahtarı", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{40,}\b", "YÜKSEK",
     "OpenAI API anahtarı gömülü; faturanıza kullanım yapılabilir.",
     "Anahtarı iptal edin, istekleri kendi sunucunuz üzerinden yapın."),
    ("SendGrid API anahtarı", r"\bSG\.[\w-]{22}\.[\w-]{43}\b", "YÜKSEK",
     "SendGrid anahtarı gömülü; adınıza e-posta (oltalama) gönderilebilir.",
     "Anahtarı döndürün ve sunucu tarafına taşıyın."),
    ("Twilio anahtarı", r"\b(?:SK|AC)[0-9a-f]{32}\b", "ORTA",
     "Twilio hesap/anahtar kimliği gömülü.",
     "Twilio anahtarlarını istemciye koymayın; geçici erişim jetonu kullanın."),
    ("Mailgun anahtarı", r"\bkey-[0-9a-f]{32}\b", "ORTA",
     "Mailgun API anahtarı gömülü olabilir.", "Anahtarı döndürün."),
    ("Square anahtarı", r"\bsq0(?:atp|csp)-[0-9A-Za-z_-]{22,43}\b", "YÜKSEK",
     "Square erişim jetonu/sırrı gömülü.", "Jetonu iptal edin."),
    ("Braintree üretim jetonu", r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}", "KRİTİK",
     "Braintree (PayPal) üretim erişim jetonu gömülü.", "Jetonu iptal edin."),
    ("Mapbox gizli jetonu", r"\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\b", "YÜKSEK",
     "Mapbox gizli (sk.) jetonu gömülü.", "Mobilde yalnızca kısıtlı pk. jetonları kullanın."),
    ("Facebook erişim jetonu", r"\bEAA[A-Za-z0-9]{80,}\b", "YÜKSEK",
     "Facebook Graph API erişim jetonu gömülü.", "Jetonu iptal edin."),
    ("Azure depolama bağlantı dizesi", r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}", "KRİTİK",
     "Azure Storage hesap anahtarı gömülü: tüm bloblar okunup silinebilir.",
     "Anahtarı döndürün; istemciye kısa ömürlü SAS jetonu verin."),
    ("URL içinde parola", r"\b[a-z][a-z0-9+.-]{1,9}://[^/\s:@\"']{1,64}:[^/\s:@\"']{1,64}@[A-Za-z0-9.-]+", "YÜKSEK",
     "Bir URL'nin içinde kullanıcı adı:parola gömülü.",
     "Kimlik bilgilerini URL'den çıkarıp güvenli kimlik doğrulama kullanın."),
    ("JWT jetonu", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "ORTA",
     "Sabit bir JWT (oturum/erişim jetonu) gömülü. Süresi dolmamışsa API erişimi sağlayabilir.",
     "Jetonları koda gömmeyin; oturum açınca sunucudan alın."),
    ("Google API anahtarı", r"\bAIza[0-9A-Za-z_-]{35}\b", "DÜŞÜK",
     "Google API anahtarı gömülü. Firebase/Maps için normaldir ancak kısıtlanmamışsa kötüye kullanılabilir.",
     "Google Cloud Console'da anahtarı paket adı + SHA-1 sertifika ve API kısıtlamasıyla sınırlayın."),
]

SIR_DESENLERI_DERLI = [(a, re.compile(r), s, ac, o) for a, r, s, ac, o in SIR_DESENLERI]

# ---------------------------------------------------------------------------
# 2) AĞ GÖSTERGELERİ
# ---------------------------------------------------------------------------
URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[A-Za-z0-9._~%\-]+(?::\d{1,5})?(?:/[^\s\"'<>\\^`{|}]*)?")
IP_RE = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{2,5})?(?![\d.])")
EPOSTA_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")

# Sürüm numarası gibi IP'ye benzeyen ama IP olmayanları ayıklamak için yaygın değerler
ZARARSIZ_IPLER = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "255.255.255.0", "1.1.1.1", "8.8.8.8",
                  "8.8.4.4", "1.0.0.1", "9.9.9.9", "10.0.2.2", "10.0.2.15", "224.0.0.251"}

# Dokümantasyon / şema / standart alan adları (URL listesinde gürültü yapmasın)
GURULTU_ALANLARI = (
    "schemas.android.com", "www.w3.org", "ns.adobe.com", "xmlpull.org", "apache.org/licenses",
    "www.apache.org", "xml.org", "purl.org", "java.sun.com", "xml.apache.org", "jsoup.org",
    "developer.android.com", "schemas.microsoft.com", "www.example.com", "example.com", "localhost",
    "json-schema.org", "opensource.org", "www.gnu.org", "creativecommons.org", "iptc.org",
    "ns.useplus.org", "schema.org", "www.slf4j.org", "kotlinlang.org", "github.com/square",
    "example.net", "example.org", "goo.gl/", "issuetracker.google.com", "plus.google.com", "www.googleapis.com/auth/",
    "xmlns.jcp.org", "ns.microsoft.com", "www.opengis.net", "cipa.jp", "aomedia.org",
)

# C2 / veri sızdırma için kötüye kullanılan altyapılar (ad, regex, seviye, açıklama)
C2_DESENLERI = [
    ("Telegram Bot API", r"api\.telegram\.org/bot", "YÜKSEK",
     "Uygulama Telegram Bot API'sine istek atıyor. Bankacılık trojanları ve casus yazılımlar çalınan SMS, "
     "kod ve ekran görüntülerini Telegram botuna gönderir."),
    ("ngrok tüneli", r"[a-z0-9-]+\.(?:ngrok\.io|ngrok-free\.app|ngrok\.app|ngrok\.dev)", "YÜKSEK",
     "ngrok tüneline bağlantı. Saldırganlar kendi bilgisayarlarını geçici adresle internete açmak için kullanır; "
     "meşru bir mağaza uygulamasında bulunmamalıdır."),
    ("Cloudflare geçici tüneli", r"[a-z0-9-]+\.trycloudflare\.com", "YÜKSEK",
     "trycloudflare.com geçici tünel adresi: kalıcı olmayan, kimliği gizli sunucu."),
    ("Dinamik DNS (DuckDNS)", r"[a-z0-9-]+\.duckdns\.org", "YÜKSEK",
     "DuckDNS dinamik DNS adresi. Ucuz/ücretsiz dinamik DNS'ler RAT ve trojan C2 sunucularında çok yaygındır."),
    ("Dinamik DNS (No-IP vb.)", r"[a-z0-9-]+\.(?:ddns\.net|hopto\.org|no-ip\.(?:org|biz|info)|zapto\.org|sytes\.net|"
     r"serveftp\.com|servehttp\.com|myftp\.biz|redirectme\.net|dynu\.net|freedns\.afraid\.org|"
     r"dyndns\.org|portmap\.io|portmap\.host)", "YÜKSEK",
     "Dinamik DNS / port yönlendirme servisi adresi; ev bağlantısından çalışan C2 sunucularının tipik işareti."),
    ("Serveo/localhost.run tüneli", r"(?:serveo\.net|localhost\.run|lhr\.life|loca\.lt)", "YÜKSEK",
     "SSH tünel servisi adresi; geçici, izlenmesi zor sunucu."),
    ("Ücretsiz web barındırma", r"[a-z0-9-]+\.(?:000webhostapp\.com|epizy\.com|rf\.gd|infinityfreeapp\.com|"
     r"web\.app/gate|herokuapp\.com/gate)", "ORTA",
     "Ücretsiz barındırma üzerinde sunucu. Oltalama ve zararlı panelleri sıkça burada barındırılır."),
    ("Pastebin ham içerik", r"pastebin\.com/raw/|paste\.ee/r/|rentry\.co/[a-z0-9]+/raw|hastebin\.com/raw", "ORTA",
     "Pastebin ham içerik adresi. Zararlılar C2 adresini veya ek yükü (payload) buradan çeker (dead-drop)."),
    ("Zararlı panel yolu", r"/(?:gate|panel|bot|inject|injects)\.php\b|/api/(?:bots|injects)\b", "YÜKSEK",
     "Bilinen bot/panel uç noktası adı (gate.php, inject.php). Bankacılık trojanı panellerinin klasik deseni."),
    ("Discord CDN/Webhook", r"discord(?:app)?\.com/api/webhooks", "YÜKSEK",
     "Discord webhook ile veri sızdırma kanalı."),
]
C2_DESENLERI_DERLI = [(a, re.compile(r, re.I), s, ac) for a, r, s, ac in C2_DESENLERI]

# ---------------------------------------------------------------------------
# 3) ŞÜPHELİ API ÇAĞRILARI (DEX metot referansları)
#    (metot_imzası, etiket, seviye, açıklama)
# ---------------------------------------------------------------------------
SUPHELI_APILER = [
    ("Landroid/telephony/SmsManager;->sendTextMessage", "sms_gonderme", "ORTA",
     "Kod içinden SMS gönderiyor."),
    ("Landroid/telephony/SmsManager;->sendMultipartTextMessage", "sms_gonderme", "ORTA",
     "Kod içinden çok parçalı SMS gönderiyor."),
    ("Landroid/telephony/SmsManager;->sendDataMessage", "sms_gonderme", "ORTA",
     "Kod içinden ikili (data) SMS gönderiyor."),
    ("Landroid/content/BroadcastReceiver;->abortBroadcast", "sms_gizleme", "YÜKSEK",
     "Yayın iptali: eski Android'lerde gelen SMS'i kullanıcıdan gizlemek için kullanılır."),
    ("Ldalvik/system/DexClassLoader;-><init>", "dinamik_kod", "ORTA",
     "Çalışma anında harici DEX/JAR kodu yüklüyor (DexClassLoader). Mağaza denetiminden sonra zararlı "
     "kod indirmenin klasik yolu."),
    ("Ldalvik/system/InMemoryDexClassLoader;-><init>", "dinamik_kod", "YÜKSEK",
     "Kodu diske yazmadan bellekten yüklüyor (InMemoryDexClassLoader): şifreli yük (packer) işareti."),
    ("Ldalvik/system/DexFile;->loadDex", "dinamik_kod", "ORTA",
     "DexFile.loadDex ile harici kod yüklüyor."),
    ("Ljava/lang/Runtime;->exec", "komut_calistirma", "DÜŞÜK",
     "Kabuk (shell) komutu çalıştırıyor."),
    ("Landroid/accessibilityservice/AccessibilityService;->performGlobalAction", "erisilebilirlik_kotuye", "YÜKSEK",
     "Erişilebilirlik ile GERİ/ANA EKRAN/BİLDİRİMLER gibi küresel eylemleri kendisi tetikliyor (kullanıcıyı "
     "ayarlardan uzaklaştırma, kaldırmayı engelleme)."),
    ("Landroid/accessibilityservice/AccessibilityService;->dispatchGesture", "erisilebilirlik_kotuye", "YÜKSEK",
     "Erişilebilirlik ile ekrana sahte dokunma/kaydırma hareketleri gönderiyor (uzaktan kontrol / ATS)."),
    ("Landroid/view/accessibility/AccessibilityNodeInfo;->performAction", "erisilebilirlik_kotuye", "ORTA",
     "Erişilebilirlik ile başka uygulamaların düğmelerine tıklıyor/metin yazıyor."),
    ("Landroid/app/admin/DevicePolicyManager;->lockNow", "cihaz_kilitleme", "ORTA",
     "Cihaz ekranını kilitleyebiliyor."),
    ("Landroid/app/admin/DevicePolicyManager;->wipeData", "cihaz_silme", "YÜKSEK",
     "Cihazı fabrika ayarlarına döndürebiliyor (tüm veriyi silme)."),
    ("Landroid/app/admin/DevicePolicyManager;->resetPassword", "cihaz_kilitleme", "YÜKSEK",
     "Ekran kilidi şifresini değiştirebiliyor (fidye yazılımı davranışı)."),
    ("Landroid/content/pm/PackageManager;->setComponentEnabledSetting", "simge_gizleme", "DÜŞÜK",
     "Kendi bileşenlerini açıp kapatıyor; başlatıcı simgesini gizlemek için kullanılabilir."),
    ("Landroid/media/projection/MediaProjectionManager;->createScreenCaptureIntent", "ekran_kaydi", "ORTA",
     "Ekran kaydı/ekran görüntüsü yakalama başlatıyor."),
    ("Landroid/media/projection/MediaProjection;->createVirtualDisplay", "ekran_kaydi", "ORTA",
     "Ekranı sanal ekrana yansıtıyor (ekran akışı / VNC benzeri uzaktan izleme)."),
    ("Landroid/media/MediaRecorder;->setAudioSource", "ses_kaydi", "DÜŞÜK",
     "Ses kaydı yapıyor."),
    ("Landroid/media/AudioRecord;-><init>", "ses_kaydi", "DÜŞÜK",
     "Ham mikrofon verisi kaydediyor."),
    ("Landroid/telephony/TelephonyManager;->getDeviceId", "cihaz_kimligi", "DÜŞÜK",
     "IMEI/cihaz kimliğini okuyor."),
    ("Landroid/telephony/TelephonyManager;->getImei", "cihaz_kimligi", "DÜŞÜK",
     "IMEI numarasını okuyor."),
    ("Landroid/telephony/TelephonyManager;->getSubscriberId", "cihaz_kimligi", "DÜŞÜK",
     "IMSI (abone kimliği) okuyor."),
    ("Landroid/telephony/TelephonyManager;->getSimSerialNumber", "cihaz_kimligi", "DÜŞÜK",
     "SIM seri numarasını okuyor."),
    ("Landroid/telephony/TelephonyManager;->getLine1Number", "cihaz_kimligi", "DÜŞÜK",
     "Telefon numaranı okuyor."),
    ("Landroid/content/ClipboardManager;->getPrimaryClip", "pano", "DÜŞÜK",
     "Panoyu (kopyaladığın metni) okuyor."),
    ("Landroid/content/pm/PackageManager;->getInstalledPackages", "uygulama_listeleme", "DÜŞÜK",
     "Yüklü uygulamaları listeliyor."),
    ("Landroid/content/pm/PackageManager;->getInstalledApplications", "uygulama_listeleme", "DÜŞÜK",
     "Yüklü uygulamaları listeliyor."),
    ("Landroid/content/pm/PackageInstaller;->createSession", "uygulama_kurma", "DÜŞÜK",
     "Başka bir uygulamanın kurulumunu başlatıyor (dropper davranışı olabilir)."),
    ("Landroid/service/notification/NotificationListenerService;->cancelNotification", "bildirim_gizleme", "ORTA",
     "Başka uygulamaların bildirimlerini siliyor (banka bildirimlerini gizleme)."),
    ("Landroid/service/notification/NotificationListenerService;->cancelAllNotifications", "bildirim_gizleme", "ORTA",
     "Tüm bildirimleri siliyor."),
    ("Landroid/webkit/WebView;->addJavascriptInterface", "webview_kopru", "DÜŞÜK",
     "WebView'e JavaScript köprüsü ekliyor; güvenilmeyen sayfa yüklenirse uygulama kodu çağrılabilir."),
    ("Landroid/os/Debug;->isDebuggerConnected", "analiz_karsiti", "DÜŞÜK",
     "Hata ayıklayıcı bağlı mı diye kontrol ediyor (analiz karşıtı)."),
    ("Landroid/location/LocationManager;->requestLocationUpdates", "konum_takibi", "DÜŞÜK",
     "Sürekli konum güncellemesi istiyor."),
    ("Landroid/provider/Settings$Secure;->putString", "ayar_degistirme", "YÜKSEK",
     "Güvenli sistem ayarlarını değiştirmeye çalışıyor (ör. erişilebilirliği kendi kendine açma)."),
    ("Landroid/app/KeyguardManager;->newKeyguardLock", "kilit_atlatma", "ORTA",
     "Ekran kilidini devre dışı bırakmaya çalışıyor."),
    ("Landroid/net/wifi/WifiManager;->getScanResults", "konum_takibi", "DÜŞÜK",
     "Çevredeki Wi-Fi ağlarını tarıyor (konum çıkarımı)."),
]

# Tip referansları (metot olmasa da tipin kullanımı anlamlı)
SUPHELI_TIPLER = [
    ("Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;", "ssl_zayif", "YÜKSEK",
     "Tüm sunucu adlarını kabul eden doğrulayıcı (AllowAllHostnameVerifier): ortadaki adam (MITM) saldırısına açık."),
    ("Landroid/net/http/SslError;", "ssl_hata_yonetimi", "BİLGİ",
     "WebView SSL hatalarını kendisi işliyor; onReceivedSslError içinde proceed() çağrılıyorsa sertifika hataları yok sayılır."),
    ("Landroid/accessibilityservice/AccessibilityService;", "erisilebilirlik_sinifi", "BİLGİ",
     "Erişilebilirlik servisi sınıfı içeriyor."),
    ("Landroid/app/admin/DeviceAdminReceiver;", "cihaz_yoneticisi_sinifi", "BİLGİ",
     "Cihaz yöneticisi alıcısı içeriyor."),
]

# ---------------------------------------------------------------------------
# 4) DİZE GÖSTERGELERİ (alt dize eşleşmesi, büyük/küçük harf duyarsız)
#    grup -> [(dize, açıklama)]
# ---------------------------------------------------------------------------
ROOT_TESPIT_DIZELERI = [
    "/system/xbin/su", "/system/bin/su", "/sbin/su", "/su/bin/su", "/system/app/superuser.apk",
    "eu.chainfire.supersu", "com.topjohnwu.magisk", "com.noshufou.android.su",
    "com.koushikdutta.superuser", "com.thirdparty.superuser", "com.yellowes.su", "test-keys",
    "/system/xbin/busybox", "com.devadvance.rootcloak", "de.robv.android.xposed.installer",
    "com.saurik.substrate", "/data/local/xbin/su", "/data/local/bin/su",
]

KOK_KOMUTLARI = [
    ("su -c", "Root yetkisiyle komut çalıştırma"),
    ("mount -o remount,rw /system", "Sistem bölümünü yazılabilir yapma"),
    ("mount -o rw,remount /system", "Sistem bölümünü yazılabilir yapma"),
    ("pm grant ", "Kendine/başkasına izin verme (pm grant)"),
    ("pm install ", "Sessiz uygulama kurma (pm install)"),
    ("pm uninstall ", "Uygulama kaldırma (pm uninstall)"),
    ("pm hide ", "Uygulama gizleme (pm hide)"),
    ("pm disable ", "Uygulama/bileşen kapatma (pm disable)"),
    ("settings put secure enabled_accessibility_services", "Erişilebilirliği komutla açma"),
    ("appops set ", "Uygulama işlemlerini (appops) değiştirme"),
    ("chmod 777", "Dosyaya herkese tam yetki verme"),
    ("chmod 0777", "Dosyaya herkese tam yetki verme"),
    ("screencap -p", "Ekran görüntüsü alma (shell)"),
    ("screenrecord", "Ekran kaydı (shell)"),
    ("iptables ", "Güvenlik duvarı kuralı değiştirme"),
    ("setenforce 0", "SELinux'u kapatma"),
    ("am force-stop", "Başka uygulamayı zorla durdurma"),
    ("dumpsys ", "Sistem dökümü alma"),
]

EMULATOR_DIZELERI = [
    "goldfish", "ranchu", "generic_x86", "sdk_gphone", "genymotion", "com.bluestacks",
    "ro.kernel.qemu", "qemu.hw.mainkeys", "/dev/qemu_pipe", "andy_vm", "vbox86",
]

KANCA_TESPIT_DIZELERI = [
    "frida-server", "frida-agent", "re.frida.server", "gum-js-loop",
    "de.robv.android.xposed.XposedBridge", "XposedBridge.jar", "libsubstrate.so", "lsposed",
]

ICERIK_URILERI = [
    ("content://sms", "SMS veritabanına doğrudan erişim"),
    ("content://mms", "MMS veritabanına doğrudan erişim"),
    ("content://call_log", "Arama geçmişine doğrudan erişim"),
    ("content://com.android.contacts", "Rehbere doğrudan erişim"),
    ("content://browser/bookmarks", "Tarayıcı geçmişi/yer imlerine erişim"),
    ("content://com.android.chrome.browser", "Chrome geçmişine erişim"),
]

# Arama yönlendirme USSD kodları (*21* koşulsuz yönlendirme) - bankacılık trojanları
# banka doğrulama aramalarını saldırgana yönlendirmek için kullanır.
USSD_YONLENDIRME_RE = re.compile(r"(?:\*|%2A)(?:21|61|62|67)(?:\*|%2A)\+?\d{6,}")

FIDYE_DIZELERI = [
    "your files have been encrypted", "your device has been locked", "pay the ransom",
    "dosyalarınız şifrelendi", "cihazınız kilitlendi", "bitcoin wallet",
]

CASUS_ANAHTAR_KELIMELER = [
    "keylogger", "callrecorder", "call_recording", "smslogger", "spyservice", "spy_service",
    "hideicon", "hide_icon", "hide_app_icon", "remote_listen", "ambient_record", "screenshot_upload",
    "upload_sms", "upload_calllog", "upload_contacts", "sms_forward", "forward_sms",
]
