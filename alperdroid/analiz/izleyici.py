# -*- coding: utf-8 -*-
"""İzleyici (tracker) SDK tespiti.

DEX içinde TANIMLI sınıf adları, izleyici imza önekleriyle karşılaştırılır
(Exodus Privacy yöntemi). Sıralı listede ikili arama (bisect) kullanıldığı için
yüz binlerce sınıflık APK'larda bile milisaniyeler sürer.
"""
from __future__ import annotations

import bisect

from ..veri.izleyiciler import IZLEYICILER

YUKSEK_ETKILI = {"Reklam", "Profilleme", "Konum", "Kimlik"}


def _onek_eslesen(sirali, onek):
    i = bisect.bisect_left(sirali, onek)
    if i < len(sirali) and sirali[i].startswith(onek):
        return sirali[i]
    return None


def izleyicileri_bul(siniflar):
    """(izleyici kaydı, eşleşen örnek sınıf) listesi döndürür.

    Exodus Privacy ile aynı ilke: yalnızca KOD imzası (sınıf öneki) kullanılır; ağ imzaları
    yanlış pozitif ürettiği için (ör. uygulamanın Facebook sayfasına verdiği link) eşleştirmede
    kullanılmaz.
    """
    sirali = siniflar if isinstance(siniflar, list) else sorted(siniflar)
    bulunan = []
    for ad, kategoriler, imzalar, _ag, web in IZLEYICILER:
        for imza in imzalar:
            ornek = _onek_eslesen(sirali, imza)
            if ornek:
                bulunan.append(({"ad": ad, "kategoriler": list(kategoriler), "web": web}, ornek))
                break
    return bulunan


def analiz(baglam, sonuc):
    apk = baglam.apk
    bulunan = izleyicileri_bul(apk.siniflar)
    liste = []
    for kayit, ornek in bulunan:
        kayit = dict(kayit)
        kayit["eslesen"] = ornek
        liste.append(kayit)
    liste.sort(key=lambda k: (not (set(k["kategoriler"]) & YUKSEK_ETKILI), k["ad"].lower()))
    sonuc.izleyiciler = liste
    baglam.notlar["izleyici_sayisi"] = len(liste)

    for k in liste:
        agir = bool(set(k["kategoriler"]) & YUKSEK_ETKILI)
        sonuc.ekle("DÜŞÜK" if agir else "BİLGİ", "İzleyici: %s" % k["ad"],
                   "Kategori: %s. %s" % (", ".join(k["kategoriler"]),
                                          "Kullanım verini reklam/profil amaçlı üçüncü tarafa gönderebilir."
                                          if agir else "Uygulama kullanımını ölçer."),
                   "", kategori="izleyici", kanit=[k["eslesen"]], etki="gizlilik", kimlik="izleyici:" + k["ad"])

    n = len(liste)
    reklam = sum(1 for k in liste if "Reklam" in k["kategoriler"])
    if n:
        if n >= 10:
            seviye = "YÜKSEK"
        elif n >= 5:
            seviye = "ORTA"
        else:
            seviye = "DÜŞÜK"
        sonuc.ekle(seviye, "%d izleyici SDK tespit edildi (%d reklam)" % (n, reklam),
                   "Uygulamaya gömülü üçüncü taraf izleme kütüphaneleri, ne yaptığını, cihaz kimliklerini ve "
                   "bazen konumunu bu şirketlerin sunucularına gönderir.",
                   "Ayarlar > Google > Reklamlar > 'Reklam kimliğini sil' yapın; mümkünse izleyicisiz "
                   "alternatif (F-Droid) uygulamaları tercih edin. Özel DNS (ör. dns.adguard-dns.com) izleyicileri azaltır.",
                   kategori="izleyici_ozet", kanit=[k["ad"] for k in liste], etki="gizlilik",
                   kimlik="izleyici:ozet")
