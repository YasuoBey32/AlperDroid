# -*- coding: utf-8 -*-
"""Zararlı yazılım / stalkerware / bankacılık trojanı sezgileri.

Bu modül tek başına "virüs var" demez; birden fazla bağımsız göstergeyi
(paket adı, sertifika, API çağrıları, dizeler, hedef listeleri, gizlenme)
birleştirerek karar verir. Her gösterge kanıtıyla birlikte raporlanır.
"""
from __future__ import annotations

from ..veri.stalkerware import STALKERWARE
from ..veri.bankalar import HEDEF_UYGULAMALAR, TURK_BANKALARI
from ..veri.desenler import (SUPHELI_APILER, SUPHELI_TIPLER, ROOT_TESPIT_DIZELERI, KOK_KOMUTLARI,
                             EMULATOR_DIZELERI, KANCA_TESPIT_DIZELERI, ICERIK_URILERI,
                             USSD_YONLENDIRME_RE, FIDYE_DIZELERI, CASUS_ANAHTAR_KELIMELER,
                             C2_DESENLERI_DERLI)

# Yalnızca adıyla eşleştirilmeyecek (çok genel) metot adları
GENEL_METOT_ADLARI = {"<init>", "exec", "putString", "start", "open", "loadDex", "setAudioSource",
                      "requestLocationUpdates", "getScanResults", "getPrimaryClip", "createVirtualDisplay",
                      "createSession", "isDebuggerConnected", "newKeyguardLock", "performAction",
                      "getDeviceId", "getImei"}

# Bilinen paketleyici / koruyucu (packer/protector) yerel kütüphaneleri
PAKETLEYICILER = {
    "libjiagu.so": "Qihoo 360 Jiagu", "libjiagu_x86.so": "Qihoo 360 Jiagu",
    "libjiagu_a64.so": "Qihoo 360 Jiagu", "libprotectClass.so": "Qihoo 360 (eski)",
    "libsecexe.so": "Bangcle", "libsecmain.so": "Bangcle", "libDexHelper.so": "SecNeo/Bangcle",
    "libexec.so": "Ijiami", "libexecmain.so": "Ijiami", "libshella.so": "Tencent Legu",
    "libshellx.so": "Tencent Legu", "libtup.so": "Tencent Legu", "libBugly.so": "Tencent Bugly",
    "libmobisec.so": "Alibaba", "libsgmain.so": "Alibaba SecurityGuard", "libbaiduprotect.so": "Baidu",
    "libnqshield.so": "NQ Shield", "libapkprotect.so": "ApkProtect", "libAPKProtect.so": "ApkProtect",
    "libkwscmm.so": "Kiwi", "libdexjni.so": "DexProtector", "libdexprotector.so": "DexProtector",
    "libjgdtc.so": "Jiagu (eski)", "libpromon.so": "Promon SHIELD", "libshield.so": "Promon SHIELD",
    "libAppGuard.so": "AppGuard", "libAppSealing.so": "AppSealing", "libarxan.so": "Arxan/Digital.ai",
    "libtosprotection.so": "Tencent", "libvdog.so": "VirboxProtector",
}

CERCEVELER = [
    ("libflutter.so", "Flutter"), ("libreactnativejni.so", "React Native"), ("libhermes.so", "React Native (Hermes)"),
    ("libmonodroid.so", "Xamarin/.NET MAUI"), ("libunity.so", "Unity"), ("libil2cpp.so", "Unity IL2CPP"),
    ("libcocos2dcpp.so", "Cocos2d-x"), ("libgodot_android.so", "Godot"), ("libapp.so", "Flutter (AOT)"),
]

# Taklit edilen markalar: etikette geçen anahtar kelime -> resmi paket önekleri
MARKALAR = {
    "ziraat": ("com.ziraat.", "com.bankkart.", "com.ziraatkatilim."),
    "garanti": ("com.garanti.",), "akbank": ("com.akbank.",), "yapı kredi": ("com.ykb.",),
    "yapikredi": ("com.ykb.",), "işcep": ("com.pozitron.iscep",), "iş bankası": ("com.pozitron.iscep", "com.isbank."),
    "vakıfbank": ("com.vakifbank.",), "vakifbank": ("com.vakifbank.",), "halkbank": ("com.tmobtech.halkbank", "com.halkbank."),
    "denizbank": ("com.denizbank.",), "enpara": ("com.enparabank.", "finansbank.enpara"),
    "qnb": ("com.finansbank.", "com.qnb"), "kuveyt": ("com.kuveytturk.",), "papara": ("com.mobillium.papara",),
    "e-devlet": ("tr.gov.turkiye.",), "edevlet": ("tr.gov.turkiye.",), "e-devlet kapısı": ("tr.gov.turkiye.",),
    "ptt": ("tr.gov.ptt", "com.ptt", "tr.com.ptt"), "whatsapp": ("com.whatsapp",),
    "instagram": ("com.instagram.",), "google chrome": ("com.android.chrome", "com.chrome."),
    "chrome": ("com.android.chrome", "com.chrome.", "org.chromium."),
    "google play": ("com.android.vending", "com.google."),
    "google": ("com.google.",),
}
SISTEM_TAKLIT_ADLARI = ("system update", "sistem güncelle", "android güncelle", "system service", "sistem servisi",
                        "sync service", "device health", "google services", "play services", "wifi service",
                        "android system", "android sistem", "güvenlik güncelle", "security update", "update service",
                        "settings", "ayarlar", "system", "sistem")
SISTEM_ONEKLERI = ("com.android.", "com.google.", "android", "com.samsung.", "com.sec.", "com.miui.", "com.xiaomi.",
                   "com.huawei.", "com.oppo.", "com.coloros.", "com.oneplus.", "com.motorola.", "com.lge.",
                   "com.sonyericsson.", "com.sony.", "com.qualcomm.", "com.mediatek.", "com.transsion.",
                   "com.realme.", "com.vivo.", "com.asus.", "com.nothing.", "com.hihonor.")


def _stalkerware(baglam, sonuc):
    apk = baglam.apk
    paket = baglam.manifest.paket
    sha1ler = {s.sha1.upper() for s in apk.imza.sertifikalar}
    alanlar = set(sonuc.ag.get("alan_adlari", []))
    for aile, diger, paketler, sertler, c2 in STALKERWARE:
        nedenler = []
        if paket and paket in paketler:
            nedenler.append("paket adı: %s" % paket)
        ortak = sha1ler & set(sertler)
        if ortak:
            nedenler.append("imza sertifikası SHA-1: %s" % next(iter(ortak)))
        alan_eslesen = sorted(a for a in alanlar if any(a == d or a.endswith("." + d) for d in c2))
        if nedenler:
            sonuc.ekle("KRİTİK", "Bilinen stalkerware: %s" % aile,
                       "Bu uygulama, kişileri gizlice izlemek için kullanılan '%s' stalkerware ailesiyle eşleşiyor%s. "
                       "Mesajlarınızı, aramalarınızı, konumunuzu ve fotoğraflarınızı üçüncü bir kişiye gönderebilir."
                       % (aile, (" (diğer adları: %s)" % ", ".join(diger[:5])) if diger else ""),
                       "Kaldırmadan önce güvenliğinizi düşünün: kaldırma işlemi kuran kişiye bildirilebilir. Güvendiğiniz "
                       "biriyle veya destek hattıyla (ALO 183, KADES uygulaması, acil durumda 112) planlayın; sonra "
                       "uygulamayı kaldırın, Google hesabı ve iCloud şifrelerinizi değiştirin.",
                       kategori="stalkerware", kanit=nedenler + alan_eslesen[:3], etki="ikisi",
                       kimlik="stalkerware:" + aile)
        elif alan_eslesen:
            sonuc.ekle("YÜKSEK", "Stalkerware altyapısına bağlantı: %s" % aile,
                       "Uygulama, '%s' stalkerware ailesinin bilinen sunucu/alan adlarını içeriyor." % aile,
                       "Uygulamayı siz kurmadıysanız güvenliğinizi planlayarak kaldırın.", kategori="stalkerware",
                       kanit=alan_eslesen[:5], etki="ikisi", kimlik="stalkerware-alan:" + aile)


def _banka_hedefleri(baglam, sonuc):
    paket = baglam.manifest.paket
    blob = baglam.blob
    res_blob = "\n".join(d for _a, d in baglam.kaynak_dizeleri).lower()
    bulunan = []
    for hedef, ad in HEDEF_UYGULAMALAR.items():
        if hedef == paket or (paket and paket.startswith(hedef + ".")):
            continue
        h = hedef.lower()
        if _tam_gecis(blob, h) or _tam_gecis(res_blob, h):
            bulunan.append((hedef, ad))
    if not bulunan:
        return
    banka = [b for b in bulunan if b[0] in TURK_BANKALARI]
    y = baglam.yetenekler
    guclu = bool(y & {"erisilebilirlik", "overlay"})
    n = len(bulunan)
    kanit = ["%s (%s)" % (ad, p) for p, ad in bulunan[:15]]
    if n >= 5 and guclu:
        sonuc.ekle("KRİTİK", "Banka uygulamalarını hedefleyen overlay listesi (%d hedef)" % n,
                   "Kodun içinde %d banka/kripto/ödeme uygulamasının paket adı var (%d Türk bankası) ve uygulama "
                   "erişilebilirlik/overlay yetkisi istiyor. Bu, bankacılık trojanlarının 'hedef listesi' kalıbıdır: "
                   "banka uygulamanız açıldığında üstüne sahte giriş ekranı koyarak şifrenizi çalar." % (n, len(banka)),
                   "Uygulamayı hemen kaldırın. Bu uygulama yüklüyken bankacılık işlemi yaptıysanız bankanızı arayıp "
                   "şifrelerinizi değiştirin, kartlarınızı kontrol ettirin.", kategori="bankaci", kanit=kanit,
                   etki="ikisi", kimlik="bankaci:hedef")
    elif n >= 5:
        sonuc.ekle("YÜKSEK", "Çok sayıda banka/finans uygulaması adı (%d)" % n,
                   "Kodda %d finans uygulamasının paket adı geçiyor. Ödeme/kampanya uygulamaları bankalara yönlendirme "
                   "için bunu yapabilir; ancak bankacılık trojanlarının hedef listesine de çok benzer." % n,
                   "Uygulamanın bir ödeme/finans uygulaması olup olmadığını doğrulayın.", kategori="bankaci",
                   kanit=kanit, etki="guvenlik", kimlik="bankaci:hedef")
    elif guclu and n >= 2:
        sonuc.ekle("ORTA", "Finans uygulaması adları + erişilebilirlik/overlay yetkisi",
                   "Kodda bazı banka/finans uygulamalarının paket adları geçiyor ve uygulama ekran üstü yetkiler istiyor.",
                   "Uygulamanın neden bu banka uygulamalarıyla ilgilendiğini sorgulayın.", kategori="bankaci",
                   kanit=kanit, etki="guvenlik", kimlik="bankaci:hedef")
    else:
        sonuc.ekle("BİLGİ", "Finans uygulaması adları geçiyor (%d)" % n,
                   "Kodda birkaç banka/finans uygulamasının paket adı var (paylaşım, yönlendirme veya uyumluluk için olabilir).",
                   "", kategori="bankaci", kanit=kanit, etki="yok", kimlik="bankaci:hedef")


def _tam_gecis(blob: str, h: str) -> bool:
    """h dizesinin paket adı olarak (öncesi/sonrası harf-rakam-nokta değil) geçip geçmediği."""
    i = blob.find(h)
    while i >= 0:
        once = blob[i - 1] if i > 0 else "\n"
        sonra = blob[i + len(h)] if i + len(h) < len(blob) else "\n"
        if not (once.isalnum() or once in "._") and not (sonra.isalnum() or sonra in "_"):
            if sonra != "." or not blob[i + len(h) + 1:i + len(h) + 2].isalpha():
                return True
        i = blob.find(h, i + 1)
    return False


def _taklit(baglam, sonuc):
    apk = baglam.apk
    paket = (baglam.manifest.paket or "").lower()
    etiketler = {e.lower() for e in (apk.uygulama_adi, apk.uygulama_adi_tr) if e}
    for etiket in etiketler:
        if etiket == paket:
            continue
        for marka, onekler in sorted(MARKALAR.items(), key=lambda x: -len(x[0])):
            if marka in etiket and not paket.startswith(tuple(o.lower() for o in onekler)):
                if marka in ("google", "chrome") and paket.startswith(SISTEM_ONEKLERI):
                    continue
                sonuc.ekle("YÜKSEK", "Marka taklidi: '%s' adlı ama resmi paket değil" % apk.uygulama_adi,
                           "Uygulama adı '%s' markasını içeriyor fakat paket adı (%s) markanın resmi paketlerinden "
                           "biri değil. Sahte banka/e-Devlet/kargo uygulamaları ve 'Chrome güncellemesi' kılığındaki "
                           "trojanlar bu yöntemle yayılır." % (marka, paket),
                           "Uygulamayı yalnızca resmi mağazadan, resmi geliştiricinin sayfasından indirin. SMS/WhatsApp "
                           "ile gelen linkten kurulan 'banka' uygulamalarını hemen silin.", kategori="zararli",
                           kanit=["etiket: %s" % apk.uygulama_adi, "paket: %s" % paket,
                                  "resmi önek: %s" % ", ".join(onekler)], etki="guvenlik", kimlik="taklit:marka")
                return
        if any(etiket == s or etiket.startswith(s + " ") or etiket.endswith(" " + s) for s in SISTEM_TAKLIT_ADLARI):
            if not paket.startswith(SISTEM_ONEKLERI):
                seviye = "YÜKSEK" if not baglam.manifest.baslatici_var else "ORTA"
                sonuc.ekle(seviye, "Sistem uygulaması kılığı: '%s'" % apk.uygulama_adi,
                           "Uygulama kendini bir sistem bileşeni gibi adlandırıyor ama üretici/Google paketi değil. "
                           "Stalkerware uygulamaları fark edilmemek için 'System Service', 'Sync Services', "
                           "'Wi-Fi' gibi adlar kullanır.",
                           "Ayarlar > Uygulamalar'da bu uygulamayı bulun; siz kurmadıysanız kaldırın.",
                           kategori="gizlenme", kanit=["etiket: %s" % apk.uygulama_adi, "paket: %s" % paket],
                           etki="guvenlik", kimlik="taklit:sistem")
                return


def _api(baglam, sonuc):
    apk = baglam.apk
    metotlar = apk.metotlar
    gruplar = {}
    adlar = {}
    for m in metotlar:
        sinif, _, ad = m.partition("->")
        adlar.setdefault(ad, sinif)
    for imza, etiket, seviye, aciklama in SUPHELI_APILER:
        ad = imza.partition("->")[2]
        eslesen = []
        if imza in metotlar:
            eslesen = [imza]
        elif ad not in GENEL_METOT_ADLARI and ad in adlar:
            # Alt sınıf üzerinden çağrı (ör. Lcom/x/Servisim;->performGlobalAction)
            eslesen = [adlar[ad] + "->" + ad]
        if eslesen:
            g = gruplar.setdefault(etiket, {"seviye": seviye, "aciklamalar": [], "kanit": []})
            if aciklama not in g["aciklamalar"]:
                g["aciklamalar"].append(aciklama)
            g["kanit"].append(eslesen[0].replace("->", "."))
            if _sira(seviye) < _sira(g["seviye"]):
                g["seviye"] = seviye
    tipler = apk.tipler
    for tip, etiket, seviye, aciklama in SUPHELI_TIPLER:
        if tip in tipler:
            g = gruplar.setdefault(etiket, {"seviye": seviye, "aciklamalar": [], "kanit": []})
            g["aciklamalar"].append(aciklama)
            g["kanit"].append(tip)
    baglam.api_eslesmeleri = gruplar

    y = baglam.yetenekler
    basliklar = {
        "sms_gonderme": "Kod içinden SMS gönderimi",
        "sms_gizleme": "Gelen SMS'i gizleme (abortBroadcast)",
        "dinamik_kod": "Çalışma anında kod yükleme",
        "komut_calistirma": "Kabuk komutu çalıştırma",
        "erisilebilirlik_kotuye": "Erişilebilirlik ile otomatik eylem/dokunma",
        "cihaz_kilitleme": "Cihazı kilitleme / şifre değiştirme",
        "cihaz_silme": "Cihazı sıfırlama yeteneği",
        "simge_gizleme": "Bileşen/simge açıp kapatma",
        "ekran_kaydi": "Ekran kaydı / yansıtma",
        "ses_kaydi": "Mikrofon kaydı",
        "cihaz_kimligi": "Kalıcı cihaz/SIM kimliklerini okuma",
        "pano": "Panoyu okuma",
        "uygulama_listeleme": "Yüklü uygulamaları listeleme",
        "uygulama_kurma": "Uygulama kurulum oturumu başlatma",
        "bildirim_gizleme": "Başka uygulamaların bildirimlerini silme",
        "webview_kopru": "WebView JavaScript köprüsü",
        "analiz_karsiti": "Hata ayıklayıcı tespiti",
        "konum_takibi": "Sürekli konum/Wi-Fi taraması",
        "ayar_degistirme": "Güvenli sistem ayarlarını yazma",
        "kilit_atlatma": "Ekran kilidini devre dışı bırakma",
        "ssl_zayif": "Zayıf TLS sunucu adı doğrulaması",
    }
    # Bağlama göre seviye ayarı: meşru uygulamalarda yaygın olanlar, yetenek yoksa düşürülür
    for etiket, g in gruplar.items():
        if etiket not in basliklar:
            continue
        seviye = g["seviye"]
        # Yetenek (servis) tanımlı değilse bu çağrılar yalnızca kütüphane kodudur (ör. androidx):
        # raporlamaya değmez.
        if etiket == "erisilebilirlik_kotuye" and "erisilebilirlik" not in y:
            continue
        if etiket in ("cihaz_kilitleme", "cihaz_silme") and "cihaz_yoneticisi" not in y:
            continue
        if etiket == "bildirim_gizleme" and "bildirim_dinleyici" not in y:
            continue
        if etiket == "sms_gizleme" and "sms_alici" not in y:
            seviye = "DÜŞÜK"
        if etiket == "sms_gonderme" and "android.permission.SEND_SMS" not in baglam.izinler:
            seviye = "BİLGİ"
        if etiket == "ses_kaydi" and "android.permission.RECORD_AUDIO" not in baglam.izinler:
            seviye = "BİLGİ"
        etki = "gizlilik" if etiket in ("ses_kaydi", "cihaz_kimligi", "pano", "uygulama_listeleme", "konum_takibi",
                                        "ekran_kaydi") else "guvenlik"
        kat = "api" if seviye in ("BİLGİ", "DÜŞÜK", "ORTA") else "zararli"
        sonuc.ekle(seviye, basliklar[etiket], " ".join(g["aciklamalar"][:3]),
                   _api_onerisi(etiket), kategori=kat, kanit=sorted(set(g["kanit"]))[:8], etki=etki,
                   kimlik="api:" + etiket)


def _api_onerisi(etiket):
    return {
        "sms_gonderme": "SMS gönderme izninin gerekçesini sorgulayın; faturanızı kontrol edin.",
        "dinamik_kod": "Mağaza dışından gelen ve sonradan kod indiren uygulamalara güvenmeyin.",
        "erisilebilirlik_kotuye": "Erişilebilirlik iznini bu uygulamaya vermeyin.",
        "cihaz_silme": "Cihaz yöneticisi yetkisini vermeyin.",
        "cihaz_kilitleme": "Cihaz yöneticisi yetkisini vermeyin.",
        "ssl_zayif": "Geliştiriciyseniz varsayılan HostnameVerifier'ı kullanın.",
        "ayar_degistirme": "WRITE_SECURE_SETTINGS iznini ADB ile vermeyin.",
        "webview_kopru": "Geliştiriciyseniz köprüyü yalnızca kendi alan adınızdaki sayfalara açın.",
    }.get(etiket, "")


def _sira(s):
    return ["KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK", "BİLGİ"].index(s)


def _dizeler(baglam, sonuc):
    blob = baglam.blob
    # --- Root komutları ---
    komutlar = [(k, a) for k, a in KOK_KOMUTLARI if k.lower() in blob]
    calistirir = "komut_calistirma" in baglam.api_eslesmeleri
    if komutlar:
        kok_komut = any(k in ("su -c", "mount -o remount,rw /system", "mount -o rw,remount /system", "pm grant ",
                              "settings put secure enabled_accessibility_services", "setenforce 0", "pm install ")
                        for k, _ in komutlar)
        seviye = "YÜKSEK" if (kok_komut and calistirir) else ("ORTA" if calistirir else "DÜŞÜK")
        sonuc.ekle(seviye, "Ayrıcalıklı kabuk komutları (%d)" % len(komutlar),
                   "Kodda root/ADB yetkisiyle çalıştırılan sistem komutları var: " +
                   ", ".join(sorted({a for _k, a in komutlar})[:6]) + ".",
                   "Root'lu cihazlarda bu uygulamaya süper kullanıcı (su) yetkisi vermeyin.",
                   kategori="zararli" if seviye == "YÜKSEK" else "api",
                   kanit=[s for k, _a in komutlar[:6] for s in baglam.dize_bul(k, 1)], etki="guvenlik",
                   kimlik="dize:root-komut")
    # --- Root tespiti ---
    rt = [d for d in ROOT_TESPIT_DIZELERI if d.lower() in blob]
    if len(rt) >= 3:
        sonuc.ekle("BİLGİ", "Root tespiti yapıyor",
                   "Uygulama cihazın root'lu olup olmadığını kontrol ediyor. Bankacılık uygulamalarında koruma amaçlı "
                   "normaldir; zararlılar ise root'lu cihazlarda yetki yükseltmek veya analizden kaçmak için kullanır.",
                   "", kategori="analiz_karsiti", kanit=rt[:8], etki="yok", kimlik="dize:root-tespit")
    # --- Emülatör / kanca tespiti ---
    em = [d for d in EMULATOR_DIZELERI if d.lower() in blob]
    kc = [d for d in KANCA_TESPIT_DIZELERI if d.lower() in blob]
    if len(em) >= 3 or kc:
        sonuc.ekle("DÜŞÜK", "Emülatör / Frida / Xposed tespiti (analiz karşıtı)",
                   "Uygulama emülatörde veya kanca araçları altında çalışıp çalışmadığını kontrol ediyor. Güvenlik "
                   "odaklı uygulamalarda koruma, zararlılarda ise sandbox analizinden kaçma amaçlıdır.",
                   "", kategori="analiz_karsiti", kanit=(em + kc)[:8], etki="guvenlik", kimlik="dize:anti-analiz")
    # --- İçerik URI'leri ---
    uri = [(u, a) for u, a in ICERIK_URILERI if u in blob]
    if uri:
        sms = any(u.startswith(("content://sms", "content://mms", "content://call_log")) for u, _ in uri)
        sonuc.ekle("ORTA" if sms else "DÜŞÜK", "Hassas veritabanlarına doğrudan erişim",
                   "Kodda şu sistem içerik adreslerine doğrudan sorgu var: " + ", ".join(a for _u, a in uri) + ".",
                   "Uygulamanın bu verilere neden eriştiğini sorgulayın.", kategori="api",
                   kanit=[u for u, _a in uri], etki="gizlilik", kimlik="dize:content-uri")
    # --- USSD yönlendirme ---
    ussd = sorted({e.group(0) for s in baglam.dize_bul("*21*", 5) + baglam.dize_bul("%2a21%2a", 5) +
                   baglam.dize_bul("*61*", 3) + baglam.dize_bul("*67*", 3)
                   for e in USSD_YONLENDIRME_RE.finditer(s)})
    if ussd:
        sonuc.ekle("YÜKSEK", "Arama yönlendirme (USSD) kodları",
                   "Kodda gelen aramaları başka numaraya yönlendiren USSD kodları (*21*...) var. Bankacılık "
                   "trojanları bankanın doğrulama aramalarını saldırgana yönlendirmek için kullanır.",
                   "Telefonunuzda ##002# tuşlayarak tüm yönlendirmeleri iptal edin ve uygulamayı kaldırın.",
                   kategori="zararli", kanit=ussd[:5], etki="guvenlik", kimlik="dize:ussd")
    # --- Fidye ---
    fidye = [d for d in FIDYE_DIZELERI if d in blob]
    if len(fidye) >= 2 or ("cihaz_yoneticisi" in baglam.yetenekler and fidye):
        sonuc.ekle("YÜKSEK", "Fidye yazılımı mesajları",
                   "Kodda dosya/cihaz kilitleme ve ödeme talebiyle ilgili ifadeler var.",
                   "Fidye ödemeyin. Güvenli Mod'da başlatıp uygulamayı kaldırın; gerekirse yedekten geri dönün.",
                   kategori="zararli", kanit=fidye[:5], etki="guvenlik", kimlik="dize:fidye")
    # --- Casus anahtar kelimeler ---
    casus = [d for d in CASUS_ANAHTAR_KELIMELER if _kelime_var(blob, d)]
    if len(casus) >= 2:
        sonuc.ekle("ORTA", "Casus yazılım terimleri (%d)" % len(casus),
                   "Kodda gizli izleme yazılımlarında sık görülen terimler var (tuş kaydı, arama kaydı, simge gizleme...).",
                   "Uygulamayı siz kurmadıysanız kaldırın.", kategori="stalkerware",
                   kanit=[s for d in casus[:5] for s in baglam.dize_bul(d, 1)], etki="ikisi", kimlik="dize:casus")


def _kelime_var(blob: str, kelime: str) -> bool:
    """Kelimenin başka bir kelimenin parçası olmadan geçip geçmediği (passkeyloginoptions != keylog)."""
    i = blob.find(kelime)
    while i >= 0:
        once = blob[i - 1] if i else " "
        sonra = blob[i + len(kelime)] if i + len(kelime) < len(blob) else " "
        if not once.isalpha() and not sonra.isalpha():
            return True
        i = blob.find(kelime, i + 1)
    return False


def _c2(baglam, sonuc):
    hedefler = set(sonuc.ag.get("url", [])) | set(sonuc.ag.get("alan_adlari", []))
    metin = "\n".join(sorted(hedefler))
    blob = baglam.blob
    for ad, rx, seviye, aciklama in C2_DESENLERI_DERLI:
        eslesen = sorted({e.group(0) for e in rx.finditer(metin)})
        if not eslesen and ad in ("Telegram Bot API", "Zararlı panel yolu"):
            eslesen = sorted({e.group(0) for e in rx.finditer(blob)})[:5]
        if eslesen:
            sonuc.ekle(seviye, "Şüpheli sunucu altyapısı: %s" % ad, aciklama,
                       "Adresleri VirusTotal/URLhaus'ta sorgulayın; uygulamanın bu altyapıya neden bağlandığını sorgulayın.",
                       kategori="c2", kanit=eslesen[:6], etki="guvenlik", kimlik="c2:" + ad)


def _paketleme(baglam, sonuc):
    apk = baglam.apk
    kutuphaneler = set(apk.yerel_kutuphaneler)
    paketleyici = sorted({v for k, v in PAKETLEYICILER.items() if k in kutuphaneler})
    cerceve = sorted({v for k, v in CERCEVELER if k in kutuphaneler})
    if any(d.startswith("assets/www/") and d.endswith("cordova.js") for d in apk.dosyalar):
        cerceve.append("Apache Cordova")
    if "assets/index.android.bundle" in apk.dosyalar and "React Native" not in cerceve:
        cerceve.append("React Native")
    sonuc.bilgi["cerceveler"] = cerceve
    sonuc.bilgi["paketleyiciler"] = paketleyici
    if paketleyici:
        sonuc.ekle("ORTA", "Kod koruyucu/paketleyici: %s" % ", ".join(paketleyici),
                   "Uygulamanın asıl kodu şifrelenmiş/gizlenmiş ve çalışırken açılıyor. Bazı bankalar tersine "
                   "mühendisliği zorlaştırmak için kullanır; zararlılar ise antivirüslerden saklanmak için.",
                   "Statik analiz sonuçları eksik olabilir; uygulamayı yalnızca resmi kaynaktan kurun.",
                   kategori="gizleme", kanit=[k for k in PAKETLEYICILER if k in kutuphaneler], etki="guvenlik",
                   kimlik="paketleyici")
    if cerceve and any(c.startswith(("Flutter", "React", "Xamarin", "Unity", "Apache")) for c in cerceve):
        sonuc.ekle("BİLGİ", "Uygulama çerçevesi: %s" % ", ".join(cerceve),
                   "Bu çerçevelerde uygulama mantığının bir kısmı DEX dışında (yerel kütüphane, JS paketi veya .NET "
                   "derlemesi) durur; DEX tabanlı tespitler o kısmı kapsamaz.", "", kategori="bilgi",
                   kanit=cerceve, etki="yok", kimlik="cerceve")
    if apk.gomulu_kod:
        dex = [g for g in apk.gomulu_kod if g["tur"] == "dex"]
        sonuc.ekle("ORTA" if dex else "DÜŞÜK", "Gömülü ek kod/paket (%d)" % len(apk.gomulu_kod),
                   "APK, assets/ veya res/raw/ içinde ikinci bir DEX/APK/JAR taşıyor. Eklenti sistemlerinde normal "
                   "olabilir; 'dropper' zararlılar asıl yükü bu şekilde gizler.",
                   "Gömülü dosyaların ne olduğunu doğrulayın.", kategori="gizleme",
                   kanit=["%s (%s, %d bayt)" % (g["dosya"], g["tur"], g["boyut"]) for g in apk.gomulu_kod[:8]],
                   etki="guvenlik", kimlik="gomulu-kod")
    if apk.zip_hileleri:
        sonuc.ekle("YÜKSEK", "ZIP yapısında analiz-karşıtı hileler",
                   "APK'nın ZIP yapısı analiz araçlarını bozmak için kasıtlı olarak değiştirilmiş (sahte şifreleme "
                   "bayrağı, geçersiz sıkıştırma yöntemi veya yinelenen girdiler). Meşru derleme araçları bunu üretmez; "
                   "bankacılık trojanlarında yaygın bir tekniktir.",
                   "Bu APK'yı kurmayın.", kategori="zararli", kanit=apk.zip_hileleri[:6], etki="guvenlik",
                   kimlik="zip-hile")
    bozuk = [u for u in apk.axml.uyarilar if "çelişiyor" in u or "düzeltildi" in u or "sınırlandı" in u]
    if bozuk:
        sonuc.ekle("ORTA", "Manifest analiz araçlarını yanıltacak şekilde değiştirilmiş",
                   "İkili manifestte Android'in yok saydığı ama analiz araçlarını bozan anormallikler var.",
                   "Kaynağı belirsiz APK'ları kurmayın.", kategori="gizleme", kanit=bozuk[:5], etki="guvenlik",
                   kimlik="axml-hile")


def analiz(baglam, sonuc):
    _stalkerware(baglam, sonuc)
    _taklit(baglam, sonuc)
    _banka_hedefleri(baglam, sonuc)
    _api(baglam, sonuc)
    _dizeler(baglam, sonuc)
    _c2(baglam, sonuc)
    _paketleme(baglam, sonuc)
