# -*- coding: utf-8 -*-
"""İzin risk analizi ve tehlikeli izin/yetenek kombinasyonları."""
from __future__ import annotations

from ..veri.izinler import izin_bilgisi, KORUMA_TR

VERI_KATEGORILERI = {"SMS", "Arama", "Rehber", "Takvim", "Konum", "Mikrofon", "Kamera",
                     "Sağlık", "Depolama", "Medya", "Hesap", "Bildirim", "Reklam", "Kimlik", "Bluetooth"}

IZIN_ONERILERI = {
    "SMS": "Bu uygulama bir SMS uygulaması değilse SMS izinlerini Ayarlar > Uygulamalar > İzinler'den kaldırın.",
    "Arama": "Arama uygulaması değilse arama/telefon izinlerini kapatın.",
    "Rehber": "Rehber erişimi gerçekten gerekmiyorsa reddedin.",
    "Takvim": "Takvim erişimini yalnızca takvim/ajanda uygulamalarına verin.",
    "Konum": "Konumu 'Yalnızca uygulama kullanılırken' ve 'Yaklaşık' olarak verin; arka plan konumunu reddedin.",
    "Mikrofon": "Mikrofonu 'Her seferinde sor' olarak ayarlayın; Android'in yeşil gösterge noktasını takip edin.",
    "Kamera": "Kamerayı 'Her seferinde sor' olarak ayarlayın.",
    "Erişilebilirlik": "Erişilebilirlik iznini YALNIZCA gerçekten engelli erişimi aracı olan, güvendiğiniz "
                       "uygulamalara verin. Ayarlar > Erişilebilirlik > İndirilen uygulamalar'dan kapatın.",
    "Yönetim": "Ayarlar > Güvenlik > Cihaz yöneticisi uygulamaları'ndan yetkiyi kaldırın.",
    "Bildirim": "Ayarlar > Bildirimler > Cihaz ve uygulama bildirimleri (Bildirim erişimi) bölümünden kapatın.",
    "Sistem": "Bu özel izni Ayarlar > Uygulamalar > Özel uygulama erişimi'nden kapatın.",
    "Kurulum": "Ayarlar > Özel uygulama erişimi > Bilinmeyen uygulamaları yükle'den izni kaldırın.",
    "Depolama": "Yalnızca seçtiğiniz fotoğraflara erişim verin (Android 14+ 'Seçili fotoğraflar').",
    "Medya": "Yalnızca seçtiğiniz fotoğraflara erişim verin.",
    "Kimlik": "Klavye/otomatik doldurma uygulamalarını yalnızca güvenilir geliştiricilerden seçin.",
}

YETENEK_ESLEME = {
    "erisilebilirlik": ("android.permission.BIND_ACCESSIBILITY_SERVICE",
                        "android.accessibilityservice.AccessibilityService"),
    "cihaz_yoneticisi": ("android.permission.BIND_DEVICE_ADMIN", "android.app.action.DEVICE_ADMIN_ENABLED"),
    "bildirim_dinleyici": ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                           "android.service.notification.NotificationListenerService"),
    "klavye": ("android.permission.BIND_INPUT_METHOD", "android.view.InputMethod"),
    "vpn": ("android.permission.BIND_VPN_SERVICE", "android.net.VpnService"),
    "nfc_hce": ("android.permission.BIND_NFC_SERVICE", "android.nfc.cardemulation.action.HOST_APDU_SERVICE"),
    "otomatik_doldurma": ("android.permission.BIND_AUTOFILL_SERVICE", "android.service.autofill.AutofillService"),
}

KOMBINASYONLAR = [
    # (gerekenler (izin veya yetenek), en_az, seviye, kategori, başlık, açıklama, öneri, etki)
    ({"erisilebilirlik", "sms_okuma", "internet"}, 3, "KRİTİK", "bankaci",
     "Bankacılık trojanı kalıbı: Erişilebilirlik + SMS okuma + İnternet",
     "Uygulama hem ekrandaki her şeyi okuyup kontrol edebiliyor, hem SMS doğrulama kodlarını görebiliyor, hem de "
     "internete veri gönderebiliyor. Anatsa, Cerberus, Hook, Ermac gibi bankacılık trojanlarının birebir izin profili.",
     "Bu uygulamayı derhal kaldırın; kaldırılmıyorsa Güvenli Mod'da başlatıp kaldırın, sonra banka şifrelerinizi değiştirin.",
     "ikisi"),
    ({"erisilebilirlik", "overlay"}, 2, "YÜKSEK", "bankaci",
     "Erişilebilirlik + Diğer uygulamaların üzerinde gösterme (overlay)",
     "Bu ikili, banka uygulaması açıldığında üstüne sahte giriş ekranı koyup yazdıklarınızı çalmak için kullanılır.",
     "Uygulamanın bu iki yetkiye gerçekten ihtiyacı olup olmadığını sorgulayın; yoksa kaldırın.", "guvenlik"),
    ({"sms_okuma", "internet"}, 2, "YÜKSEK", "izin_kombinasyonu",
     "SMS okuma + İnternet: doğrulama kodları dışarı aktarılabilir",
     "Uygulama SMS'lerini okuyabiliyor ve internete erişebiliyor. Bankaların gönderdiği OTP kodları sunucuya iletilebilir.",
     "Bu bir SMS uygulaması değilse SMS izinlerini kaldırın.", "ikisi"),
    ({"sms_gonderme", "internet", "acilista_baslama"}, 3, "ORTA", "izin_kombinasyonu",
     "SMS gönderme + İnternet + Açılışta başlama",
     "Uzaktan komutla SMS gönderen (SMS solucanı / ücretli SMS) zararlıların tipik profili.",
     "SMS gönderme izninin gerekçesini sorgulayın.", "guvenlik"),
    ({"bildirim_dinleyici", "internet"}, 2, "ORTA", "izin_kombinasyonu",
     "Bildirim erişimi + İnternet: bildirim içerikleri dışarı aktarılabilir",
     "Tüm bildirimlerinizi (WhatsApp mesajları, banka kodları) okuyabilir ve internete gönderebilir.",
     "Bildirim erişimini yalnızca akıllı saat/otomasyon gibi gerçekten ihtiyaç duyan uygulamalara verin.", "gizlilik"),
    ({"cihaz_yoneticisi", "erisilebilirlik"}, 2, "YÜKSEK", "zararli",
     "Cihaz yöneticisi + Erişilebilirlik: kaldırılması zor zararlı kalıbı",
     "Cihaz yöneticisi yetkisi uygulamanın kaldırılmasını engeller; erişilebilirlik ise kullanıcı ayarlara gidince "
     "ekranı geri atabilir. Fidye yazılımları ve trojanlar bu ikiliyi kullanır.",
     "Güvenli Mod'da başlatın, cihaz yöneticisi yetkisini kaldırın ve uygulamayı silin.", "guvenlik"),
    ({"android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.RECORD_AUDIO",
      "android.permission.READ_CALL_LOG", "android.permission.READ_SMS", "android.permission.READ_CONTACTS",
      "acilista_baslama", "android.permission.CAMERA"}, 5, "YÜKSEK", "stalkerware",
     # Not: arka plan konumu bu kalıp için ZORUNLU (aşağıda ayrıca denetlenir); mesajlaşma
     # uygulamaları diğer izinlerin çoğunu meşru olarak ister.
     "Gözetim profili: konum + mikrofon + arama/SMS + rehber kombinasyonu",
     "İzin profili, bir kişiyi gizlice izlemeye yarayan 'stalkerware' uygulamalarıyla örtüşüyor: arka planda konum, "
     "ortam dinleme, arama ve mesaj kayıtları.",
     "Bu uygulamayı siz kurmadıysanız birisi telefonunuza erişip kurmuş olabilir. Kanıt için ekran görüntüsü alın, "
     "güvenilir birine danışın (Türkiye: ALO 183 / KADES), sonra kaldırın.", "ikisi"),
    ({"android.permission.REQUEST_INSTALL_PACKAGES", "internet", "acilista_baslama"}, 3, "ORTA", "izin_kombinasyonu",
     "Uygulama kurma isteği + İnternet + Açılışta başlama (dropper kalıbı)",
     "İnternetten başka APK indirip kurdurabilir. 'Dropper' zararlılar masum görünür, asıl zararlıyı sonradan indirir.",
     "Uygulama bir mağaza/güncelleyici değilse 'Bilinmeyen uygulamaları yükle' iznini kapatın.", "guvenlik"),
    ({"klavye", "internet"}, 2, "ORTA", "izin_kombinasyonu",
     "Klavye servisi + İnternet",
     "Klavye olarak yazdığınız her şeyi görür ve internete gönderebilir (şifreler dahil).",
     "Üçüncü taraf klavyeleri yalnızca tanınmış geliştiricilerden kullanın.", "gizlilik"),
]


def analiz(baglam, sonuc):
    m = baglam.manifest
    liste = []
    for ad in m.izinler:
        bilgi = izin_bilgisi(ad)
        if ad in m.izin_azami_sdk:
            bilgi["azami_sdk"] = m.izin_azami_sdk[ad]
        bilgi["koruma_tr"] = KORUMA_TR.get(bilgi["koruma"], "Uygulama tanımlı")
        liste.append(bilgi)
    liste.sort(key=lambda b: (-b["risk"], b["ad"]))
    sonuc.izinler = liste

    for b in liste:
        risk = b["risk"]
        if risk < 6:
            continue
        if b["koruma"] in ("sistem",) or (b["koruma"] == "imza" and b["ad"].startswith("android.permission.BIND_")):
            # Normal uygulamaya verilmeyen izin: gerçek yetki değil ama niyet göstergesi
            if risk >= 7:
                sonuc.ekle("ORTA", "Sistem izni isteniyor: %s" % b["baslik"],
                           "%s Bu izin yalnızca sistem/üretici uygulamalarına verilir; normal bir uygulamanın "
                           "istemesi niyet hakkında ipucu verir." % b["aciklama"],
                           "Uygulamanın neden bu sistem iznini istediğini sorgulayın.",
                           kategori="izin", kanit=[b["ad"]], etki="guvenlik", kimlik="izin:" + b["ad"])
            continue
        if risk >= 9:
            seviye = "YÜKSEK"
        elif risk >= 8:
            seviye = "ORTA"
        else:
            seviye = "DÜŞÜK"
        ek = ""
        if "azami_sdk" in b:
            ek = " (Yalnızca Android API %d ve altında istenir.)" % b["azami_sdk"]
            seviye = "DÜŞÜK" if seviye != "DÜŞÜK" else "BİLGİ"
        etki = "gizlilik" if b["kategori"] in VERI_KATEGORILERI else "guvenlik"
        sonuc.ekle(seviye, "%s izni" % b["baslik"], b["aciklama"] + ek,
                   IZIN_ONERILERI.get(b["kategori"], "Bu izne gerçekten ihtiyaç olup olmadığını sorgulayın."),
                   kategori="izin", kanit=[b["ad"]], etki=etki, kimlik="izin:" + b["ad"])

    # Bağlama (BIND_*) servisleriyle gelen özel yetenekler
    y = baglam.yetenekler
    ozel = [
        ("erisilebilirlik", "YÜKSEK", "Erişilebilirlik servisi tanımlıyor",
         "Uygulama bir erişilebilirlik servisi içeriyor. Etkinleştirilirse ekrandaki her şeyi okuyabilir, sizin yerinize "
         "dokunabilir ve kendine izin verebilir. Android'in en güçlü ve en çok kötüye kullanılan yetkisidir.",
         "Erişilebilirlik", "ikisi"),
        ("cihaz_yoneticisi", "YÜKSEK", "Cihaz yöneticisi alıcısı tanımlıyor",
         "Etkinleştirilirse ekranı kilitleyebilir, şifreyi değiştirebilir, cihazı sıfırlayabilir ve kaldırılmayı zorlaştırabilir.",
         "Yönetim", "guvenlik"),
        ("bildirim_dinleyici", "ORTA", "Bildirim dinleyici servisi tanımlıyor",
         "Etkinleştirilirse tüm bildirimlerinizi (mesaj içerikleri, banka kodları) okuyabilir ve silebilir.",
         "Bildirim", "gizlilik"),
        ("klavye", "ORTA", "Klavye (giriş yöntemi) servisi tanımlıyor",
         "Varsayılan klavye yapılırsa yazdığınız her şeyi görebilir.", "Kimlik", "gizlilik"),
        ("vpn", "ORTA", "VPN servisi tanımlıyor",
         "Etkinleştirilirse tüm internet trafiğiniz bu uygulamanın üzerinden geçer.", "Sistem", "gizlilik"),
        ("nfc_hce", "DÜŞÜK", "NFC kart emülasyonu (HCE) servisi tanımlıyor",
         "Telefonu temassız kart gibi davrandırabilir. Ödeme/ulaşım uygulamalarında normaldir; NFC aktarma "
         "(NGate tipi) zararlılarında da görülür.", "Sistem", "guvenlik"),
        ("otomatik_doldurma", "ORTA", "Otomatik doldurma servisi tanımlıyor",
         "Parola yöneticisi gibi formlara erişir; güvenilmeyen bir uygulamada şifreleriniz risk altındadır.",
         "Kimlik", "gizlilik"),
    ]
    for yet, seviye, baslik, aciklama, kat, etki in ozel:
        if yet in y:
            izin_adi, eylem = YETENEK_ESLEME.get(yet, ("", ""))
            ilgili = [b.ad for b in m.bilesenler if (izin_adi and b.izin == izin_adi) or
                      (eylem and eylem in b.eylemler)]
            sonuc.ekle(seviye, baslik, aciklama, IZIN_ONERILERI.get(kat, ""), kategori="yetenek",
                       kanit=ilgili[:5], etki=etki, kimlik="yetenek:" + yet)

    # Kombinasyonlar
    havuz = set(baglam.izinler) | y
    for gerek, en_az, seviye, kat, baslik, aciklama, oneri, etki in KOMBINASYONLAR:
        eslesen = sorted(gerek & havuz)
        if kat == "stalkerware" and "android.permission.ACCESS_BACKGROUND_LOCATION" not in havuz:
            if len(eslesen) >= en_az:
                sonuc.ekle("DÜŞÜK", "Geniş kişisel veri erişimi (mikrofon, kamera, arama/rehber)",
                           "Uygulama birçok hassas veri kaynağına erişim istiyor. Mesajlaşma/arama uygulamalarında "
                           "normaldir; arka plan konumu olmadığı için gözetim profiline tam uymuyor.",
                           "Her izni yalnızca ilgili özelliği kullanırken verin.", kategori="izin_kombinasyonu",
                           kanit=[e.replace("android.permission.", "") for e in eslesen], etki="gizlilik",
                           kimlik="kombinasyon:genis-veri")
            continue
        if len(eslesen) >= en_az:
            sonuc.ekle(seviye, baslik, aciklama, oneri, kategori=kat,
                       kanit=[e.replace("android.permission.", "") for e in eslesen], etki=etki,
                       kimlik="kombinasyon:" + baslik[:30])
