# -*- coding: utf-8 -*-
"""Minimal ASN.1 DER çözücüsü ve X.509 sertifika okuyucu.

APK imza sertifikaları META-INF/*.RSA (PKCS#7 SignedData) içinde veya APK
İmza Şeması v2/v3 bloğunda DER biçiminde durur. OpenSSL/cryptography gibi
bağımlılıklar olmadan sertifikanın sahibini (subject), yayıncısını (issuer),
geçerlilik tarihlerini, anahtar türü/uzunluğunu ve parmak izlerini çıkarırız.
"""
from __future__ import annotations

import datetime as _dt
import hashlib

# Sınıf/etiket sabitleri
EVRENSEL, UYGULAMA, BAGLAM, OZEL = 0, 1, 2, 3
INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 0x02, 0x03, 0x04, 0x05, 0x06
UTF8STRING, PRINTABLE, T61, IA5, UTCTIME, GENTIME, BMP, UNIVERSAL_STR = 0x0C, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1E, 0x1C
SEQUENCE, SET = 0x10, 0x11

OID_ADLARI = {
    "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C",
    "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O",
    "2.5.4.11": "OU", "2.5.4.12": "T", "2.5.4.42": "GN",
    "1.2.840.113549.1.9.1": "E",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10040.4.3": "SHA1withDSA",
    "2.16.840.1.101.3.4.3.2": "SHA256withDSA",
    "1.3.101.112": "Ed25519",
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.2.840.113549.1.7.2": "signedData", "1.2.840.113549.1.7.1": "data",
}

ZAYIF_IMZA_ALGORITMALARI = {"MD5withRSA", "SHA1withRSA", "SHA1withDSA", "SHA1withECDSA"}


class ASN1Hatasi(Exception):
    pass


class Dugum:
    """Bir TLV (etiket-uzunluk-değer) düğümü."""

    __slots__ = ("sinif", "yapisal", "etiket", "bas", "deger_bas", "son", "veri", "belirsiz")

    def __init__(self, veri, sinif, yapisal, etiket, bas, deger_bas, son, belirsiz=False):
        self.belirsiz = belirsiz
        self.veri = veri
        self.sinif = sinif
        self.yapisal = yapisal
        self.etiket = etiket
        self.bas = bas
        self.deger_bas = deger_bas
        self.son = son

    @property
    def deger(self) -> bytes:
        return self.veri[self.deger_bas:self.son]

    @property
    def ham(self) -> bytes:
        """Etiket ve uzunluk dahil tüm DER kodlaması."""
        return self.veri[self.bas:self.son]

    def cocuklar(self):
        if not self.yapisal:
            return []
        return list(dugumler(self.veri, self.deger_bas, self.son))

    def __repr__(self):
        return "<Dugum sınıf=%d etiket=0x%02x boy=%d>" % (self.sinif, self.etiket, self.son - self.deger_bas)


def oku(veri: bytes, p: int = 0, sinir: int = None) -> Dugum:
    if sinir is None:
        sinir = len(veri)
    if p + 2 > sinir:
        raise ASN1Hatasi("Beklenmeyen veri sonu @%d" % p)
    bas = p
    b = veri[p]
    p += 1
    sinif = b >> 6
    yapisal = bool(b & 0x20)
    etiket = b & 0x1F
    if etiket == 0x1F:  # çok baytlı etiket
        etiket = 0
        while True:
            c = veri[p]
            p += 1
            etiket = (etiket << 7) | (c & 0x7F)
            if not c & 0x80:
                break
    u = veri[p]
    p += 1
    if u & 0x80:
        n = u & 0x7F
        if n == 0:
            # BER belirsiz uzunluk (bazı eski PKCS#7 dosyalarında görülür)
            son = _belirsiz_son(veri, p, sinir)
            return Dugum(veri, sinif, yapisal, etiket, bas, p, son, True)
        if n > 4:
            raise ASN1Hatasi("Uzunluk alanı çok büyük")
        u = int.from_bytes(veri[p:p + n], "big")
        p += n
    son = p + u
    if son > sinir:
        raise ASN1Hatasi("Düğüm sınırı aşıyor (@%d, %d > %d)" % (bas, son, sinir))
    return Dugum(veri, sinif, yapisal, etiket, bas, p, son)


def _belirsiz_son(veri, p, sinir):
    """Belirsiz uzunluklu düğümün içerik sonunu (00 00 sonlandırıcısının konumu) bulur."""
    while p + 2 <= sinir:
        if veri[p] == 0 and veri[p + 1] == 0:
            return p
        d = oku(veri, p, sinir)
        p = d.son + (2 if d.belirsiz else 0)
    raise ASN1Hatasi("Belirsiz uzunluk sonlandırıcısı bulunamadı")


def dugumler(veri, p, son):
    while p < son:
        if veri[p] == 0 and p + 1 < son and veri[p + 1] == 0:
            break
        d = oku(veri, p, son)
        yield d
        p = d.son + (2 if d.belirsiz else 0)


def oid_coz(b: bytes) -> str:
    if not b:
        return ""
    ilk = b[0]
    parcalar = [str(min(ilk // 40, 2)), str(ilk - 40 * min(ilk // 40, 2))]
    deger = 0
    for c in b[1:]:
        deger = (deger << 7) | (c & 0x7F)
        if not c & 0x80:
            parcalar.append(str(deger))
            deger = 0
    return ".".join(parcalar)


def zaman_coz(d: Dugum):
    s = d.deger.decode("ascii", "replace").rstrip("Z")
    try:
        if d.etiket == UTCTIME:
            yil = int(s[:2])
            yil += 2000 if yil < 50 else 1900
            ay, gun, sa, dk = int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10])
            sn = int(s[10:12]) if len(s) >= 12 else 0
        else:
            yil, ay, gun = int(s[:4]), int(s[4:6]), int(s[6:8])
            sa, dk = int(s[8:10]), int(s[10:12])
            sn = int(s[12:14]) if len(s) >= 14 else 0
        return _dt.datetime(yil, ay, gun, sa, dk, sn, tzinfo=_dt.timezone.utc)
    except (ValueError, IndexError):
        return None


def dize_coz(d: Dugum) -> str:
    v = d.deger
    if d.etiket == BMP:
        return v.decode("utf-16-be", "replace")
    if d.etiket == UNIVERSAL_STR:
        return v.decode("utf-32-be", "replace")
    if d.etiket == T61:
        return v.decode("latin-1", "replace")
    return v.decode("utf-8", "replace")


def ad_coz(d: Dugum):
    """X.501 Name -> [(kısa_ad, değer), ...]"""
    sonuc = []
    for rdn in d.cocuklar():
        for atv in rdn.cocuklar():
            c = atv.cocuklar()
            if len(c) >= 2 and c[0].etiket == OID:
                oid = oid_coz(c[0].deger)
                sonuc.append((OID_ADLARI.get(oid, oid), dize_coz(c[1])))
    return sonuc


def ad_metni(ciftler) -> str:
    return ", ".join("%s=%s" % (k, v) for k, v in ciftler)


class Sertifika:
    """Ayrıştırılmış X.509 sertifikası."""

    def __init__(self, der: bytes):
        self.der = der
        self.sha256 = hashlib.sha256(der).hexdigest()
        self.sha1 = hashlib.sha1(der).hexdigest()
        self.md5 = hashlib.md5(der).hexdigest()
        kok = oku(der)
        if kok.etiket != SEQUENCE:
            raise ASN1Hatasi("Sertifika SEQUENCE ile başlamıyor")
        parca = kok.cocuklar()
        if len(parca) < 3:
            raise ASN1Hatasi("Sertifika eksik")
        tbs = parca[0].cocuklar()
        i = 0
        self.surum = 1
        if tbs and tbs[0].sinif == BAGLAM and tbs[0].etiket == 0:
            v = tbs[0].cocuklar()
            self.surum = int.from_bytes(v[0].deger, "big") + 1 if v else 1
            i = 1
        self.seri_no = int.from_bytes(tbs[i].deger, "big", signed=True)
        alg = tbs[i + 1].cocuklar()
        self.imza_algoritmasi = OID_ADLARI.get(oid_coz(alg[0].deger), oid_coz(alg[0].deger)) if alg else "?"
        self.yayinci = ad_coz(tbs[i + 2])
        gecerlilik = tbs[i + 3].cocuklar()
        self.baslangic = zaman_coz(gecerlilik[0]) if gecerlilik else None
        self.bitis = zaman_coz(gecerlilik[1]) if len(gecerlilik) > 1 else None
        self.sahip = ad_coz(tbs[i + 4])
        self.anahtar_turu, self.anahtar_boyu, self.egri = self._anahtar(tbs[i + 5])
        dis_alg = parca[1].cocuklar()
        if dis_alg:
            self.imza_algoritmasi = OID_ADLARI.get(oid_coz(dis_alg[0].deger), self.imza_algoritmasi)

    @staticmethod
    def _anahtar(spki: Dugum):
        c = spki.cocuklar()
        if len(c) < 2:
            return "?", 0, ""
        alg = c[0].cocuklar()
        oid = oid_coz(alg[0].deger) if alg else ""
        tur = OID_ADLARI.get(oid, oid)
        egri = ""
        bit = c[1].deger[1:]  # ilk bayt: kullanılmayan bit sayısı
        boy = 0
        try:
            if tur == "RSA":
                rsa = oku(bit).cocuklar()
                modul = rsa[0].deger.lstrip(b"\x00")
                boy = len(modul) * 8 - (8 - modul[0].bit_length()) if modul else 0
            elif tur == "EC":
                if len(alg) > 1 and alg[1].etiket == OID:
                    egri = OID_ADLARI.get(oid_coz(alg[1].deger), oid_coz(alg[1].deger))
                boy = {"P-256": 256, "P-384": 384, "P-521": 521}.get(egri, (len(bit) - 1) * 4)
            elif tur == "DSA":
                if len(alg) > 1:
                    p = alg[1].cocuklar()[0].deger.lstrip(b"\x00")
                    boy = len(p) * 8
            elif tur == "Ed25519":
                boy = 256
        except (ASN1Hatasi, IndexError):
            pass
        return tur, boy, egri

    # Kolay erişim
    def alan(self, ciftler, anahtar):
        return next((v for k, v in ciftler if k == anahtar), "")

    @property
    def sahip_cn(self):
        return self.alan(self.sahip, "CN")

    @property
    def yayinci_cn(self):
        return self.alan(self.yayinci, "CN")

    @property
    def kendinden_imzali(self):
        return self.sahip == self.yayinci

    def sozluk(self) -> dict:
        return {
            "sahip": ad_metni(self.sahip), "yayinci": ad_metni(self.yayinci),
            "sahip_cn": self.sahip_cn, "yayinci_cn": self.yayinci_cn,
            "seri_no": hex(self.seri_no), "surum": self.surum,
            "imza_algoritmasi": self.imza_algoritmasi,
            "anahtar": "%s %d bit%s" % (self.anahtar_turu, self.anahtar_boyu,
                                       (" (" + self.egri + ")") if self.egri else ""),
            "gecerlilik_baslangic": _iso(self.baslangic),
            "gecerlilik_bitis": _iso(self.bitis),
            "sha256": self.sha256, "sha1": self.sha1, "md5": self.md5,
            "kendinden_imzali": self.kendinden_imzali,
        }


def _iso(t):
    """Saat dilimli zamanı taşınabilir ISO-8601 (UTC, 'Z') metnine çevirir."""
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def pkcs7_sertifikalari(der: bytes):
    """PKCS#7 SignedData içindeki sertifikaların DER baytlarını döndürür."""
    kok = oku(der)
    c = kok.cocuklar()
    if len(c) < 2 or c[0].etiket != OID:
        raise ASN1Hatasi("PKCS#7 ContentInfo değil")
    if oid_coz(c[0].deger) != "1.2.840.113549.1.7.2":
        raise ASN1Hatasi("PKCS#7 SignedData değil")
    sd = c[1].cocuklar()[0].cocuklar()
    sonuc = []
    for d in sd:
        if d.sinif == BAGLAM and d.etiket == 0 and d.yapisal:
            for s in d.cocuklar():
                if s.etiket == SEQUENCE:
                    sonuc.append(s.ham)
    return sonuc
