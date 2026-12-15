# -*- coding: utf-8 -*-
"""Manifest yapılandırma denetimi: bayraklar, SDK sürümleri, dışa açık bileşenler,
ağ güvenlik yapılandırması ve kalıcılık mekanizmaları."""
from __future__ import annotations

from ..bicimler.manifest import BILESEN_TR

ANDROID_SURUMLERI = {
    1: "1.0", 9: "2.3", 14: "4.0", 16: "4.1", 19: "4.4", 21: "5.0", 22: "5.1", 23: "6.0", 24: "7.0",
    25: "7.1", 26: "8.0", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12", 32: "12L", 33: "13",
    34: "14", 35: "15", 36: "16", 37: "17",
}


def android_surumu(api):
    if api is None:
        return "?"
    if api in ANDROID_SURUMLERI:
        return "Android %s" % ANDROID_SURUMLERI[api]
    eniyi = max((k for k in ANDROID_SURUMLERI if k <= api), default=1)
    return "Android %s+" % ANDROID_SURUMLERI[eniyi]


def analiz(baglam, sonuc):
    apk = baglam.apk
    m = baglam.manifest

    # --- Bayraklar ----------------------------------------------------------
    if m.hata_ayiklanabilir:
        sonuc.ekle("YÜKSEK", "Uygulama hata ayıklanabilir (debuggable=true)",
                   "Üretim sürümünde debuggable açık bırakılmış. USB/ADB erişimi olan biri uygulamanın içine girip "
                   "verilerini okuyabilir, kodunu çalışırken değiştirebilir. Mağazadan gelen bir uygulamada olmamalı.",
                   "Geliştiriciyseniz release derlemesinde android:debuggable kaldırın. Kullanıcıysanız bu APK'nın "
                   "resmi sürüm olduğundan emin olun.", kategori="yapilandirma", kanit=["android:debuggable=true"],
                   etki="guvenlik", kimlik="manifest:debuggable")
    if m.test_amacli:
        sonuc.ekle("ORTA", "Test amaçlı derleme (testOnly=true)",
                   "Bu APK yalnızca test için işaretlenmiş; normalde mağazada dağıtılamaz. Resmi olmayan bir "
                   "kaynaktan gelmiş olabilir.", "Uygulamayı resmi mağazadan indirin.",
                   kategori="yapilandirma", kanit=["android:testOnly=true"], etki="guvenlik",
                   kimlik="manifest:testOnly")
    if m.yedek_izni and (m.hedef_sdk or 0) < 31:
        sonuc.ekle("DÜŞÜK", "Uygulama verisi ADB ile yedeklenebilir (allowBackup)",
                   "allowBackup açık ve hedef SDK 31'in altında: telefona fiziksel erişimi olan biri 'adb backup' ile "
                   "uygulamanın özel verilerini (oturum jetonları dahil) kopyalayabilir.",
                   "Geliştiriciyseniz android:allowBackup=\"false\" yapın veya hassas dosyaları yedekten hariç tutun.",
                   kategori="yapilandirma", kanit=["android:allowBackup=%s" % ("true" if m.yedek_izni_belirtilmis else "(varsayılan true)")],
                   etki="guvenlik", kimlik="manifest:allowBackup")

    # --- SDK ----------------------------------------------------------------
    hedef = m.hedef_sdk or 0
    if hedef and hedef < 23:
        sonuc.ekle("YÜKSEK", "Çok eski hedef SDK (%d): çalışma zamanı izin sistemini atlıyor" % hedef,
                   "targetSdkVersion 23'ün altında olduğu için Android, 'tehlikeli' izinlerin TAMAMINI kurulumda tek "
                   "seferde verir; kullanıcıya tek tek sorulmaz. Zararlılar bu yüzden bilerek eski SDK hedefler. "
                   "Android 14+ bu uygulamaların kurulmasını engeller.",
                   "Bu APK'yı kurmayın; güncel sürümünü resmi mağazadan arayın.", kategori="yapilandirma",
                   kanit=["targetSdkVersion=%d (%s)" % (hedef, android_surumu(hedef))], etki="ikisi",
                   kimlik="manifest:targetSdk")
    elif hedef and hedef < 30:
        sonuc.ekle("DÜŞÜK", "Eski hedef SDK (%d)" % hedef,
                   "Uygulama %s davranışını hedefliyor; daha yeni Android'lerin gizlilik korumalarından (paket görünürlüğü, "
                   "kapsamlı depolama vb.) kısmen muaf." % android_surumu(hedef),
                   "Geliştiriciyseniz targetSdkVersion'ı güncelleyin (Google Play şu an en az 34-35 istiyor).",
                   kategori="yapilandirma", kanit=["targetSdkVersion=%d" % hedef], etki="guvenlik",
                   kimlik="manifest:targetSdk")
    if m.min_sdk and m.min_sdk < 21:
        sonuc.ekle("BİLGİ", "Çok eski Android sürümlerinde çalışabiliyor (minSdk %d)" % m.min_sdk,
                   "Uygulama %s gibi artık güvenlik güncellemesi almayan sürümlere kurulabiliyor." % android_surumu(m.min_sdk),
                   "Geliştiriciyseniz minSdk'yı yükseltmeyi değerlendirin.", kategori="yapilandirma",
                   kanit=["minSdkVersion=%d" % m.min_sdk], etki="yok", kimlik="manifest:minSdk")

    # --- Paylaşılan kullanıcı ----------------------------------------------
    if m.paylasilan_kullanici:
        sistem = m.paylasilan_kullanici.startswith("android.uid.")
        sonuc.ekle("YÜKSEK" if sistem else "BİLGİ",
                   "Paylaşılan kullanıcı kimliği: %s" % m.paylasilan_kullanici,
                   "Uygulama sistem kullanıcı kimliğiyle çalışmak istiyor; yalnızca platform anahtarıyla imzalı "
                   "üretici uygulamalarında geçerlidir." if sistem else
                   "Aynı geliştiricinin diğer uygulamalarıyla verilerini paylaşabilir (kullanımdan kaldırılmış özellik).",
                   "Sistem uygulaması değilse şüpheyle yaklaşın." if sistem else "",
                   kategori="yapilandirma", kanit=[m.paylasilan_kullanici], etki="guvenlik",
                   kimlik="manifest:sharedUserId")

    # --- Ağ güvenliği -------------------------------------------------------
    _ag_guvenligi(apk, m, sonuc)

    # --- Bileşenler ---------------------------------------------------------
    gruplar = {}
    for b in m.bilesenler:
        if not b.etkin or not b.korumasiz:
            continue
        if b.tur in ("activity", "activity-alias") and b.baslatici:
            continue
        gruplar.setdefault(b.tur, []).append(b)
    sonuc.bilesenler = {
        "toplam": len(m.bilesenler),
        "tur_sayilari": {t: len(m.tur(t)) for t in ("activity", "activity-alias", "service", "receiver", "provider")},
        "disa_acik_korumasiz": {t: [b.ad for b in l] for t, l in gruplar.items()},
        "baslatici_var": m.baslatici_var,
    }
    if gruplar.get("provider"):
        l = gruplar["provider"]
        sonuc.ekle("YÜKSEK" if any(b.uri_izni or not b.okuma_izni for b in l) and len(l) > 1 else "ORTA",
                   "İzinsiz dışa açık içerik sağlayıcı (%d)" % len(l),
                   "Diğer uygulamalar bu içerik sağlayıcılardan izin istemeden veri okuyup yazabilir; SQL enjeksiyonu "
                   "veya dosya yolu geçişi (path traversal) açıkları sık görülür.",
                   "Geliştiriciyseniz android:exported=\"false\" yapın veya readPermission/writePermission ile "
                   "imza seviyesinde koruyun.", kategori="bilesen", kanit=[_kisalt(b, m) for b in l],
                   etki="guvenlik", kimlik="bilesen:provider")
    if gruplar.get("service"):
        l = gruplar["service"]
        sonuc.ekle("ORTA", "İzinsiz dışa açık servis (%d)" % len(l),
                   "Cihazdaki herhangi bir uygulama bu servisleri başlatabilir/bağlanabilir ve beklenmeyen işlemler "
                   "tetikleyebilir.", "Geliştiriciyseniz servisleri exported=\"false\" yapın veya izinle koruyun.",
                   kategori="bilesen", kanit=[_kisalt(b, m) for b in l], etki="guvenlik", kimlik="bilesen:service")
    if gruplar.get("receiver"):
        l = gruplar["receiver"]
        sonuc.ekle("DÜŞÜK", "İzinsiz dışa açık yayın alıcısı (%d)" % len(l),
                   "Diğer uygulamalar bu alıcılara sahte yayın (broadcast) gönderebilir.",
                   "Geliştiriciyseniz sistem yayınları dışındaki alıcıları exported=\"false\" yapın.",
                   kategori="bilesen", kanit=[_kisalt(b, m) for b in l], etki="guvenlik", kimlik="bilesen:receiver")
    etkinlikler = gruplar.get("activity", []) + gruplar.get("activity-alias", [])
    if etkinlikler:
        sonuc.ekle("BİLGİ", "Dışa açık etkinlik (%d)" % len(etkinlikler),
                   "Diğer uygulamalar ve web bağlantıları bu ekranları doğrudan açabilir (derin bağlantılar, paylaşım "
                   "hedefleri). Genellikle normaldir; girdileri doğrulanmalıdır.",
                   "Geliştiriciyseniz dışa açık etkinliklerin gelen Intent verisini doğruladığından emin olun.",
                   kategori="bilesen", kanit=[_kisalt(b, m) for b in etkinlikler], etki="yok",
                   kimlik="bilesen:activity")

    # --- Kalıcılık ve gizlenme --------------------------------------------
    acilis = m.niyet_dinleyenler("android.intent.action.BOOT_COMPLETED") + \
        m.niyet_dinleyenler("android.intent.action.QUICKBOOT_POWERON")
    if acilis:
        sonuc.ekle("BİLGİ", "Telefon açılınca otomatik başlıyor",
                   "Uygulama cihaz açılışını dinliyor; hatırlatıcı/alarm uygulamalarında normaldir, zararlılar ise "
                   "kalıcılık için kullanır.", "", kategori="kalicilik",
                   kanit=sorted({_kisalt(b, m) for b in acilis}), etki="yok", kimlik="kalicilik:boot")

    sms_alicilar = m.niyet_dinleyenler("android.provider.Telephony.SMS_RECEIVED")
    yuksek = [b for b in sms_alicilar if any(f.oncelik >= 999 for f in b.filtreler)]
    if yuksek:
        sonuc.ekle("YÜKSEK", "SMS'leri varsayılan uygulamadan ÖNCE yakalıyor (öncelik ≥ 999)",
                   "Gelen SMS alıcısı en yüksek öncelikle kaydedilmiş: mesajları mesajlaşma uygulamasından önce görüp "
                   "eski Android'lerde gizleyebilir. Banka OTP kodlarını çalan zararlıların klasik yöntemi.",
                   "Bu bir SMS/güvenlik uygulaması değilse kaldırın.", kategori="zararli",
                   kanit=["%s (öncelik %d)" % (_kisalt(b, m), max(f.oncelik for f in b.filtreler)) for b in yuksek],
                   etki="ikisi", kimlik="sms:oncelik")
    elif sms_alicilar:
        sonuc.ekle("ORTA", "Gelen SMS'leri dinliyor",
                   "SMS_RECEIVED yayınını dinleyen alıcı var: her gelen SMS'in içeriğini görür.",
                   "Bu bir SMS uygulaması değilse SMS izinlerini kaldırın.", kategori="izin",
                   kanit=[_kisalt(b, m) for b in sms_alicilar], etki="gizlilik", kimlik="sms:alici")

    gizli = [b for b in m.bilesenler if b.son_gorevlerden_gizli and b.tur == "activity"]
    if gizli and not m.baslatici_var:
        sonuc.ekle("ORTA", "Son kullanılanlar listesinden gizlenen ekranlar",
                   "Bazı ekranlar 'son kullanılan uygulamalar' listesinde görünmeyecek şekilde ayarlanmış ve uygulamanın "
                   "başlatıcı simgesi yok: kullanıcıdan saklanma davranışı.",
                   "Uygulamayı tanımıyorsanız kaldırın.", kategori="gizlenme",
                   kanit=[_kisalt(b, m) for b in gizli][:5], etki="guvenlik", kimlik="gizlenme:recents")

    if not m.baslatici_var:
        ozel_tur = baglam.yetenekler & {"klavye", "vpn", "otomatik_doldurma"}
        duvar = any("android.service.wallpaper.WallpaperService" in b.eylemler for b in m.bilesenler)
        if not ozel_tur and not duvar:
            sonuc.ekle("ORTA", "Başlatıcı (ana ekran) simgesi yok",
                       "Uygulamanın ana ekranda/uygulama çekmecesinde görünen bir simgesi yok. Eklenti, tema veya "
                       "kütüphane olabilir; ancak stalkerware ve trojanlar da kurulduktan sonra görünmez olmak için "
                       "simgesiz gelir.",
                       "Ayarlar > Uygulamalar listesinden bu uygulamayı bulup ne olduğunu doğrulayın.",
                       kategori="gizlenme", kanit=[m.paket], etki="guvenlik", kimlik="gizlenme:baslatici")


def _kisalt(b, m):
    ad = b.ad
    if m.paket and ad.startswith(m.paket + "."):
        ad = ad[len(m.paket):]
    return ad


def _ag_guvenligi(apk, m, sonuc):
    nsc = m.ag_guvenlik_yapilandirmasi
    kok = apk.xml_kaynak(nsc) if nsc is not None else None
    taban_acik = None
    alan_acik = []
    kullanici_ca = False
    sabitleme = False
    if kok is not None:
        for t in kok.tumu("base-config"):
            v = t.al("cleartextTrafficPermitted")
            if v is not None:
                taban_acik = bool(v) if isinstance(v, bool) else str(v).lower() == "true"
            for c in t.tumu("certificates"):
                if str(c.al("src", "")) == "user":
                    kullanici_ca = True
        for d in kok.tumu("domain-config"):
            v = d.al("cleartextTrafficPermitted")
            acik = bool(v) if isinstance(v, bool) else str(v).lower() == "true"
            if acik:
                alan_acik.extend(str(x.metin or "").strip() for x in d.bul("domain"))
            for c in d.tumu("certificates"):
                if str(c.al("src", "")) == "user":
                    kullanici_ca = True
            if d.tumu("pin-set"):
                sabitleme = True
    acik = taban_acik if taban_acik is not None else m.acik_trafik
    sonuc.bilgi["ag_guvenlik"] = {
        "yapilandirma_dosyasi": bool(kok is not None),
        "sifresiz_trafik": acik, "sifresiz_alanlar": [a for a in alan_acik if a],
        "kullanici_sertifikalarina_guven": kullanici_ca, "sertifika_sabitleme": sabitleme,
    }
    if acik:
        aciklama = ("Uygulama şifresiz HTTP trafiğine izin veriyor. Aynı Wi-Fi ağındaki biri (kafe, otel, okul) "
                    "trafiği okuyup değiştirebilir.")
        kanit = []
        if taban_acik:
            kanit.append("network_security_config: base-config cleartextTrafficPermitted=true")
        elif m.acik_trafik_belirtilmis:
            kanit.append("android:usesCleartextTraffic=true")
        else:
            kanit.append("Hedef SDK < 28: şifresiz trafik varsayılan olarak açık")
        sonuc.ekle("ORTA" if (taban_acik or m.acik_trafik_belirtilmis) else "DÜŞÜK",
                   "Şifresiz (HTTP) trafiğe izin veriliyor", aciklama,
                   "Geliştiriciyseniz usesCleartextTraffic=\"false\" yapın, gerekiyorsa yalnızca belirli alan adlarına "
                   "domain-config ile izin verin.", kategori="ag", kanit=kanit, etki="ikisi", kimlik="ag:cleartext")
    elif alan_acik:
        sonuc.ekle("DÜŞÜK", "Bazı alan adları için şifresiz trafik serbest",
                   "Ağ güvenlik yapılandırması belirli alan adlarına HTTP izni veriyor.",
                   "Bu alan adlarının HTTPS'e taşınması önerilir.", kategori="ag", kanit=alan_acik[:10],
                   etki="guvenlik", kimlik="ag:cleartext-alan")
    if kullanici_ca:
        sonuc.ekle("ORTA", "Kullanıcının yüklediği sertifikalara güveniliyor",
                   "Uygulama, kullanıcı tarafından yüklenen kök sertifikalara güveniyor; cihaza sahte sertifika "
                   "yükletilirse (ör. kurumsal/kötü niyetli profil) HTTPS trafiği okunabilir.",
                   "Geliştiriciyseniz <certificates src=\"user\"/> satırını yalnızca debug-overrides içinde kullanın.",
                   kategori="ag", kanit=["<certificates src=\"user\"/>"], etki="guvenlik", kimlik="ag:userca")
    if sabitleme:
        sonuc.ekle("BİLGİ", "Sertifika sabitleme (pinning) kullanılıyor",
                   "Uygulama belirli sunucular için sertifika sabitleme yapıyor; ortadaki adam saldırılarına karşı "
                   "olumlu bir önlem.", "", kategori="ag", kanit=["<pin-set>"], etki="yok", kimlik="ag:pinning")
