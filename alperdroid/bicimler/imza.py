# -*- coding: utf-8 -*-
"""APK imza şemalarının (v1 / v2 / v3 / v3.1) çözümlenmesi.

* v1 (JAR imzası): META-INF/*.RSA|*.DSA|*.EC dosyaları PKCS#7 SignedData içerir.
* v2/v3: ZIP merkezi dizininden hemen önce "APK Sig Block 42" sihirli değeriyle
  biten "APK İmza Bloğu" bulunur. Blok, (uzunluk, kimlik, değer) çiftlerinden
  oluşur. v2 = 0x7109871a, v3 = 0xf05368c0, v3.1 = 0x1b93ad61.

Not: Bu modül imzaları KRİPTOGRAFİK olarak doğrulamaz (bunun için RSA/EC
matematiği gerekir); sertifika kimliğini ve meta veriyi çıkarır. Bütünlük
doğrulaması için Android SDK'daki `apksigner verify` önerilir.
"""
from __future__ import annotations

import struct

from .asn1 import Sertifika, pkcs7_sertifikalari, ASN1Hatasi

SIHIRLI = b"APK Sig Block 42"
BLOK_KIMLIKLERI = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
    0x42726577: "dolgu",
    0x6DFF800D: "kaynak-damgası",
    0x2146444E: "google-play-frosting",
    0x504B4453: "bağımlılık-meta",
}


def _eocd_bul(f, boy):
    oku_boy = min(boy, 65535 + 22)
    f.seek(boy - oku_boy)
    kuyruk = f.read(oku_boy)
    i = kuyruk.rfind(b"PK\x05\x06")
    if i < 0:
        return None
    eocd = kuyruk[i:]
    if len(eocd) < 22:
        return None
    cd_ofs = struct.unpack_from("<I", eocd, 16)[0]
    return cd_ofs


def imza_blogu_oku(yol: str):
    """APK İmza Bloğu içindeki (kimlik -> değer baytları) sözlüğünü döndürür."""
    with open(yol, "rb") as f:
        f.seek(0, 2)
        boy = f.tell()
        cd_ofs = _eocd_bul(f, boy)
        if cd_ofs is None or cd_ofs < 32 or cd_ofs > boy:
            return {}
        f.seek(cd_ofs - 24)
        alt = f.read(24)
        if alt[8:] != SIHIRLI:
            return {}
        blok_boy = struct.unpack_from("<Q", alt, 0)[0]
        if blok_boy > cd_ofs or blok_boy < 24:
            return {}
        f.seek(cd_ofs - blok_boy - 8)
        blok = f.read(blok_boy + 8)
    if struct.unpack_from("<Q", blok, 0)[0] != blok_boy:
        return {}
    ciftler = {}
    p = 8
    son = len(blok) - 24
    while p + 12 <= son:
        uzunluk = struct.unpack_from("<Q", blok, p)[0]
        if uzunluk < 4 or p + 8 + uzunluk > son:
            break
        kimlik = struct.unpack_from("<I", blok, p + 8)[0]
        ciftler[kimlik] = blok[p + 12:p + 8 + uzunluk]
        p += 8 + uzunluk
    return ciftler


def _uzunluk_onekli(veri: bytes, p: int):
    n = struct.unpack_from("<I", veri, p)[0]
    return veri[p + 4:p + 4 + n], p + 4 + n


def _dizi(veri: bytes):
    """uzunluk önekli öğelerden oluşan diziyi gezer."""
    p = 0
    while p + 4 <= len(veri):
        oge, p = _uzunluk_onekli(veri, p)
        yield oge


def v2v3_sertifikalari(deger: bytes):
    """v2/v3 imzalayan bloklarından sertifika DER listelerini çıkarır."""
    sonuc = []
    imzalayanlar, _ = _uzunluk_onekli(deger, 0)
    for imzalayan in _dizi(imzalayanlar):
        imzali_veri, _ = _uzunluk_onekli(imzalayan, 0)
        _ozetler, p = _uzunluk_onekli(imzali_veri, 0)
        sertler, p = _uzunluk_onekli(imzali_veri, p)
        sonuc.extend(list(_dizi(sertler)))
    return sonuc


class ImzaBilgisi:
    """APK imza özetini toplar."""

    def __init__(self):
        self.semalar = []           # ["v1", "v2", "v3"]
        self.sertifikalar = []      # Sertifika nesneleri (tekilleştirilmiş)
        self.v1_dosyalari = []
        self.play_frosting = False
        self.kaynak_damgasi = False
        self.hatalar = []

    def sozluk(self):
        return {
            "semalar": self.semalar,
            "v1_dosyalari": self.v1_dosyalari,
            "google_play_frosting": self.play_frosting,
            "kaynak_damgasi": self.kaynak_damgasi,
            "sertifikalar": [s.sozluk() for s in self.sertifikalar],
            "hatalar": self.hatalar,
        }


def imzalari_coz(yol: str, zf) -> ImzaBilgisi:
    bilgi = ImzaBilgisi()
    gorulen = set()

    def ekle(der):
        try:
            s = Sertifika(der)
        except (ASN1Hatasi, IndexError, ValueError, struct.error) as h:
            bilgi.hatalar.append("Sertifika okunamadı: %s" % h)
            return
        if s.sha256 not in gorulen:
            gorulen.add(s.sha256)
            bilgi.sertifikalar.append(s)

    for ad in zf.namelist():
        ust = ad.upper()
        if ust.startswith("META-INF/") and ust.count("/") == 1 and ust.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC"):
            bilgi.v1_dosyalari.append(ad)
            try:
                for der in pkcs7_sertifikalari(zf.read(ad)):
                    ekle(der)
            except (ASN1Hatasi, IndexError, ValueError) as h:
                bilgi.hatalar.append("%s çözülemedi: %s" % (ad, h))
    if bilgi.v1_dosyalari:
        bilgi.semalar.append("v1")
    try:
        blok = imza_blogu_oku(yol)
    except (OSError, struct.error) as h:
        blok = {}
        bilgi.hatalar.append("İmza bloğu okunamadı: %s" % h)
    for kimlik, deger in blok.items():
        ad = BLOK_KIMLIKLERI.get(kimlik)
        if ad in ("v2", "v3", "v3.1"):
            bilgi.semalar.append(ad)
            try:
                for der in v2v3_sertifikalari(deger):
                    ekle(der)
            except (struct.error, IndexError) as h:
                bilgi.hatalar.append("%s bloğu çözülemedi: %s" % (ad, h))
        elif ad == "google-play-frosting":
            bilgi.play_frosting = True
        elif ad == "kaynak-damgası":
            bilgi.kaynak_damgasi = True
    return bilgi
