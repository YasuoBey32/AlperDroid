# -*- coding: utf-8 -*-
"""İki APK'nın analiz sonuçlarını karşılaştırır.

Kullanım alanları:
  * Aynı uygulamanın iki sürümü: yeni sürüm hangi izinleri/izleyicileri ekledi?
  * Aynı uygulamanın iki dağıtımı: Google Play ile F-Droid derlemesi arasındaki fark
  * "Resmi" APK ile internetten indirilen "mod/premium" APK: imza ve kod farkı
"""
from __future__ import annotations

from .cekirdek import SEVIYELER


def _kume_farki(a, b):
    a, b = set(a), set(b)
    return sorted(b - a), sorted(a - b), sorted(a & b)


def _bulgu_anahtari(b):
    return b.get("kimlik") or b.get("baslik")


def karsilastir(s1, s2) -> dict:
    """İki AnalizSonucu'nu karşılaştırıp sözlük döndürür (1 = eski/referans, 2 = yeni/aday)."""
    d1, d2 = s1.sozluk(), s2.sozluk()
    u1, u2 = d1["uygulama"], d2["uygulama"]

    # --- İmza ---
    sert1 = {c["sha256"]: c for c in d1["sertifika"].get("sertifikalar", [])}
    sert2 = {c["sha256"]: c for c in d2["sertifika"].get("sertifikalar", [])}
    ayni_imza = bool(sert1) and set(sert1) == set(sert2)
    ortak_imza = bool(set(sert1) & set(sert2))

    # --- İzinler ---
    iz1 = {i["ad"]: i for i in d1["izinler"]}
    iz2 = {i["ad"]: i for i in d2["izinler"]}
    iz_eklenen, iz_kaldirilan, _ = _kume_farki(iz1, iz2)

    # --- İzleyiciler ---
    tr1 = {t["ad"]: t for t in d1["izleyiciler"]}
    tr2 = {t["ad"]: t for t in d2["izleyiciler"]}
    tr_eklenen, tr_kaldirilan, tr_ortak = _kume_farki(tr1, tr2)

    # --- Bulgular ---
    b1 = {_bulgu_anahtari(b): b for b in d1["bulgular"]}
    b2 = {_bulgu_anahtari(b): b for b in d2["bulgular"]}
    bl_eklenen, bl_kaldirilan, _ = _kume_farki(b1, b2)

    def sirala(liste, kaynak):
        return sorted((kaynak[k] for k in liste), key=lambda b: (SEVIYELER.index(b["seviye"]), b["baslik"]))

    # --- Ağ ---
    al_eklenen, al_kaldirilan, _ = _kume_farki(d1["ag"].get("alan_adlari", []), d2["ag"].get("alan_adlari", []))

    # --- Bileşenler / boyut ---
    sayilar = {}
    for anahtar, ad in (("boyut", "Boyut (bayt)"), ("izin_sayisi", "İzin"), ("bilesen_sayisi", "Bileşen"),
                        ("dex_sayisi", "DEX dosyası"), ("sinif_sayisi", "Sınıf"), ("dize_sayisi", "Dize"),
                        ("yerel_kutuphane_sayisi", "Yerel kütüphane"), ("dosya_sayisi", "Dosya"),
                        ("hedef_sdk", "Hedef SDK"), ("min_sdk", "Min SDK")):
        x, y = u1.get(anahtar) or 0, u2.get(anahtar) or 0
        sayilar[anahtar] = {"ad": ad, "1": x, "2": y, "fark": y - x}

    puan = {}
    for alan in ("gizlilik", "guvenlik"):
        x, y = d1["puan"][alan], d2["puan"][alan]
        puan[alan] = {"1": x["puan"], "2": y["puan"], "harf1": x["harf"], "harf2": y["harf"],
                      "fark": y["puan"] - x["puan"]}

    # --- Özet yorum ---
    yorum = []
    ayni_paket = u1.get("paket") == u2.get("paket")
    if ayni_paket:
        yorum.append("Aynı paket (%s): %s → %s" % (u1.get("paket"), u1.get("surum_adi") or "?",
                                                    u2.get("surum_adi") or "?"))
    else:
        yorum.append("Farklı paketler: %s ↔ %s" % (u1.get("paket"), u2.get("paket")))
    if u1.get("sha256") == u2.get("sha256"):
        yorum.append("İki dosya bayt bayt AYNI (SHA-256 eşit).")
    if ayni_imza:
        yorum.append("İmza sertifikaları aynı: ikisi de aynı geliştirici anahtarıyla imzalanmış.")
    elif ortak_imza:
        yorum.append("İmza sertifikalarının bir kısmı ortak (anahtar döndürme veya çoklu imzalayan).")
    else:
        cn1 = ", ".join(c.get("sahip_cn") or c["sha256"][:12] for c in sert1.values()) or "imzasız"
        cn2 = ", ".join(c.get("sahip_cn") or c["sha256"][:12] for c in sert2.values()) or "imzasız"
        if ayni_paket:
            yorum.append("İMZALAR FARKLI (%s ↔ %s): biri diğerinin üzerine güncelleme olarak kurulamaz. Resmi "
                         "olmayan bir kaynaktan geliyorsa yeniden paketlenmiş (repack) olabilir; bilinen bir "
                         "dağıtıcıysa (ör. F-Droid kendi anahtarıyla imzalar) normaldir." % (cn1, cn2))
        else:
            yorum.append("İmza sertifikaları farklı (%s ↔ %s)." % (cn1, cn2))
    if tr_eklenen or tr_kaldirilan:
        yorum.append("İzleyici farkı: +%d / -%d (%d → %d)." % (len(tr_eklenen), len(tr_kaldirilan), len(tr1), len(tr2)))
    if iz_eklenen or iz_kaldirilan:
        tehlikeli = [i for i in iz_eklenen if iz2[i].get("risk", 0) >= 6]
        yorum.append("İzin farkı: +%d / -%d%s." % (len(iz_eklenen), len(iz_kaldirilan),
                                                   (" (yüksek riskli yeni: %s)" % ", ".join(
                                                       i.rsplit(".", 1)[-1] for i in tehlikeli[:5])) if tehlikeli else ""))
    for alan, ad in (("gizlilik", "Gizlilik"), ("guvenlik", "Güvenlik")):
        f = puan[alan]["fark"]
        if f:
            yorum.append("%s puanı %+d (%d → %d)." % (ad, f, puan[alan]["1"], puan[alan]["2"]))
    yeni_ciddi = [b2[k] for k in bl_eklenen if b2[k]["seviye"] in ("KRİTİK", "YÜKSEK")]
    if yeni_ciddi:
        yorum.append("Yalnızca 2. APK'da görülen ciddi bulgular: " + "; ".join(b["baslik"] for b in yeni_ciddi[:4]))
    if d1["karar"] != d2["karar"]:
        yorum.append("Karar değişti: %s → %s." % (d1["karar"], d2["karar"]))

    return {
        "arac": "AlperDroid", "tur": "karsilastirma",
        "apk1": {"dosya": u1.get("dosya_adi"), "paket": u1.get("paket"), "ad": u1.get("ad"),
                 "surum": u1.get("surum_adi"), "sha256": u1.get("sha256"), "karar": d1["karar"]},
        "apk2": {"dosya": u2.get("dosya_adi"), "paket": u2.get("paket"), "ad": u2.get("ad"),
                 "surum": u2.get("surum_adi"), "sha256": u2.get("sha256"), "karar": d2["karar"]},
        "ayni_paket": ayni_paket, "ayni_imza": ayni_imza, "ortak_imza": ortak_imza,
        "imza1": [{"sahip_cn": c.get("sahip_cn"), "sahip": c.get("sahip"), "sha256": k} for k, c in sert1.items()],
        "imza2": [{"sahip_cn": c.get("sahip_cn"), "sahip": c.get("sahip"), "sha256": k} for k, c in sert2.items()],
        "imza_semalari": [u1.get("imza_semalari"), u2.get("imza_semalari")],
        "google_play_damgasi": [d1["sertifika"].get("google_play_frosting"), d2["sertifika"].get("google_play_frosting")],
        "puan": puan,
        "sayilar": sayilar,
        "izinler": {"eklenen": [iz2[i] for i in iz_eklenen], "kaldirilan": [iz1[i] for i in iz_kaldirilan]},
        "izleyiciler": {"eklenen": [tr2[t] for t in tr_eklenen], "kaldirilan": [tr1[t] for t in tr_kaldirilan],
                        "ortak": tr_ortak},
        "bulgular": {"eklenen": sirala(bl_eklenen, b2), "kaldirilan": sirala(bl_kaldirilan, b1)},
        "alan_adlari": {"eklenen": al_eklenen, "kaldirilan": al_kaldirilan},
        "yorum": yorum,
    }
