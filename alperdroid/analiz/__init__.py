# -*- coding: utf-8 -*-
"""Analiz orkestrasyonu: bir APK'yı tüm modüllerden geçirip AnalizSonucu üretir."""
from __future__ import annotations

import os
import time

from ..bicimler.apk import APK
from ..cekirdek import AnalizSonucu
from .baglam import Baglam
from . import manifest_denetimi, izin, sir_ve_ag, izleyici, zararli, sertifika
from .manifest_denetimi import android_surumu

MODULLER = [
    ("sertifika", sertifika.analiz),
    ("manifest", manifest_denetimi.analiz),
    ("izin", izin.analiz),
    ("sir_ve_ag", sir_ve_ag.analiz),
    ("izleyici", izleyici.analiz),
    ("zararli", zararli.analiz),
]


def bilgi_ozeti(apk) -> dict:
    m = apk.manifest
    return {
        "dosya_adi": os.path.basename(apk.yol),
        "boyut": apk.boyut,
        "md5": apk.ozet["md5"], "sha1": apk.ozet["sha1"], "sha256": apk.ozet["sha256"],
        "paket": m.paket, "ad": apk.uygulama_adi, "ad_tr": apk.uygulama_adi_tr or None,
        "surum_adi": str(m.surum_adi or ""), "surum_kodu": m.surum_kodu,
        "min_sdk": m.min_sdk, "min_android": android_surumu(m.min_sdk),
        "hedef_sdk": m.hedef_sdk, "hedef_android": android_surumu(m.hedef_sdk),
        "derleme_sdk": m.derleme_sdk,
        "uygulama_sinifi": m.uygulama_sinifi or None,
        "izin_sayisi": len(m.izinler), "bilesen_sayisi": len(m.bilesenler),
        "dex_sayisi": len(apk.dexler), "sinif_sayisi": len(apk.siniflar), "dize_sayisi": len(apk.dizeler),
        "yerel_mimariler": apk.yerel_mimariler, "yerel_kutuphane_sayisi": len(apk.yerel_kutuphaneler),
        "dil_sayisi": len(apk.kaynaklar.diller()) if apk.kaynaklar is not None else 0,
        "dosya_sayisi": len(apk.dosyalar),
        "baslatici_simgesi": m.baslatici_var,
        "imza_semalari": apk.imza.semalar,
        "virustotal": "https://www.virustotal.com/gui/file/%s" % apk.ozet["sha256"],
    }


def analiz_et(yol: str, ilerleme=None) -> AnalizSonucu:
    """APK'yı analiz eder. ilerleme(modul_adi) her modülden önce çağrılır (isteğe bağlı)."""
    bas = time.time()
    sonuc = AnalizSonucu(yol)
    with APK(yol) as apk:
        sonuc.bilgi = bilgi_ozeti(apk)
        sonuc.uyarilar = list(apk.uyarilar)
        baglam = Baglam(apk)
        sonuc.bilgi["yetenekler"] = sorted(baglam.yetenekler)
        for ad, islev in MODULLER:
            if ilerleme:
                ilerleme(ad)
            try:
                islev(baglam, sonuc)
            except Exception as h:  # bir modülün hatası tüm analizi durdurmasın
                sonuc.uyarilar.append("%s modülü hata verdi: %s: %s" % (ad, type(h).__name__, h))
        sonuc.manifest_xml = apk.axml.xml()
    sonuc.puanla()
    sonuc.sure = time.time() - bas
    return sonuc
