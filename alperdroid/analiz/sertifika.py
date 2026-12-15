# -*- coding: utf-8 -*-
"""İmza sertifikası analizi: imza şemaları, debug sertifikası, zayıf algoritmalar,
geçerlilik ve bilinen kötü sertifikalar."""
from __future__ import annotations

import datetime as _dt

from ..bicimler.asn1 import ZAYIF_IMZA_ALGORITMALARI

DEBUG_CN = ("android debug",)
# AOSP'nin herkese açık test anahtarlarıyla (testkey/platform) imzalanmış uygulamalar
# herkes tarafından taklit edilebilir. AOSP build/target/product/security/*.x509.pem
# dosyalarının SHA-256 parmak izleri:
AOSP_TEST_SERTIFIKALARI = {
    "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc": "AOSP testkey",
    "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8": "AOSP platform",
    "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd": "AOSP shared",
    "465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e": "AOSP media",
    "e1dbadce60dc080d15b58a014b0dcf9400e24de23fa00b287a5a982bfebda2ee": "AOSP networkstack",
}


def analiz(baglam, sonuc):
    apk = baglam.apk
    imza = apk.imza
    m = baglam.manifest
    sertler = imza.sertifikalar
    sonuc.sertifika = imza.sozluk()
    sonuc.sertifika["virustotal"] = "https://www.virustotal.com/gui/file/%s" % apk.ozet["sha256"]

    if not imza.semalar:
        sonuc.ekle("YÜKSEK", "APK imzasız",
                   "Hiçbir imza şeması (v1/v2/v3) bulunamadı. Android imzasız APK'ları kurmaz; bu dosya değiştirilmiş "
                   "veya bozuk olabilir.", "Bu dosyayı kurmayın; uygulamayı resmi kaynaktan yeniden indirin.",
                   kategori="imza", kanit=["imza şeması yok"], etki="guvenlik", kimlik="imza:yok")
        return
    if imza.semalar == ["v1"] and (m.min_sdk or 1) < 24:
        sonuc.ekle("ORTA", "Yalnızca v1 (JAR) imzası: Janus açığına açık (CVE-2017-13156)",
                   "Uygulama yalnızca eski v1 şemasıyla imzalanmış ve Android 5.0-8.0 cihazlara kurulabiliyor. Janus "
                   "açığı sayesinde saldırgan imzayı bozmadan APK'ya kod ekleyebilir.",
                   "Geliştiriciyseniz v2/v3 imza şemalarını etkinleştirin (apksigner varsayılanı).",
                   kategori="imza", kanit=["şemalar: v1", "minSdk=%s" % m.min_sdk], etki="guvenlik",
                   kimlik="imza:janus")
    for s in sertler:
        cn = (s.sahip_cn or "").lower()
        if any(d in cn for d in DEBUG_CN):
            sonuc.ekle("YÜKSEK", "Debug sertifikasıyla imzalı",
                       "APK, Android SDK'nın herkese açık 'Android Debug' anahtarıyla imzalanmış. Resmi mağaza sürümleri "
                       "böyle imzalanmaz; bu APK yeniden paketlenmiş (repack) veya resmi olmayan bir derleme olabilir.",
                       "Uygulamayı resmi mağazadan kurun.", kategori="imza", kanit=["CN=%s" % s.sahip_cn],
                       etki="guvenlik", kimlik="imza:debug")
        if s.sha256 in AOSP_TEST_SERTIFIKALARI:
            sonuc.ekle("YÜKSEK", "AOSP test anahtarıyla imzalı (%s)" % AOSP_TEST_SERTIFIKALARI[s.sha256],
                       "Bu anahtarın özel kısmı herkese açık; herkes bu imzayla uygulama üretebilir.",
                       "Kurmayın.", kategori="imza", kanit=[s.sha256], etki="guvenlik", kimlik="imza:aosp")
        if s.imza_algoritmasi in ZAYIF_IMZA_ALGORITMALARI:
            sonuc.ekle("DÜŞÜK", "Zayıf imza algoritması: %s" % s.imza_algoritmasi,
                       "Sertifika SHA-1/MD5 tabanlı imza kullanıyor. Eski uygulamalarda yaygındır (anahtar değiştirilemediği "
                       "için); v2/v3 imza bloğu yine SHA-256 kullanıyorsa pratik risk düşüktür.",
                       "Geliştiriciyseniz APK İmza Şeması v3 ile anahtar döndürmeyi (key rotation) değerlendirin.",
                       kategori="imza", kanit=[s.imza_algoritmasi], etki="guvenlik", kimlik="imza:zayif-alg")
        if s.anahtar_turu == "RSA" and 0 < s.anahtar_boyu < 2048:
            sonuc.ekle("DÜŞÜK", "Kısa RSA anahtarı (%d bit)" % s.anahtar_boyu,
                       "2048 bitten kısa RSA anahtarları günümüz standartlarının altındadır.",
                       "Geliştiriciyseniz v3 anahtar döndürme ile 2048+ bitlik anahtara geçin.", kategori="imza",
                       kanit=["RSA %d" % s.anahtar_boyu], etki="guvenlik", kimlik="imza:kisa-anahtar")
        simdi = _dt.datetime.now(_dt.timezone.utc)
        if s.bitis and s.bitis < simdi:
            sonuc.ekle("BİLGİ", "Sertifikanın süresi dolmuş",
                       "İmza sertifikasının geçerlilik süresi %s tarihinde bitmiş. Android kurulumda bu tarihi "
                       "denetlemez; ancak yeniden imzalanmış/eski bir APK işareti olabilir." % s.bitis.date(),
                       "", kategori="imza", kanit=[str(s.bitis.date())], etki="yok", kimlik="imza:suresi-dolmus")
        if s.baslangic and (simdi - s.baslangic).days < 30:
            sonuc.ekle("DÜŞÜK", "Çok yeni oluşturulmuş imza sertifikası",
                       "Sertifika son 30 gün içinde oluşturulmuş. Yeni geliştiricilerde normaldir; zararlı kampanyalarda "
                       "her dalga için yeni sertifika üretilir.", "", kategori="imza",
                       kanit=[s.baslangic.strftime("%Y-%m-%d %H:%M UTC")], etki="guvenlik", kimlik="imza:yeni")
    if len(sertler) > 1:
        sonuc.ekle("BİLGİ", "Birden fazla imzalayan sertifika (%d)" % len(sertler),
                   "APK birden fazla sertifika taşıyor (v3 anahtar döndürme veya çoklu imzalayan).", "",
                   kategori="imza", kanit=[s.sahip_cn or s.sha256[:16] for s in sertler], etki="yok",
                   kimlik="imza:coklu")
    if imza.play_frosting:
        sonuc.ekle("BİLGİ", "Google Play damgası (frosting) var",
                   "APK, Google Play tarafından dağıtıldığını gösteren meta veri bloğu içeriyor.", "",
                   kategori="imza", kanit=["APK Signing Block 0x2146444e"], etki="yok", kimlik="imza:play")
