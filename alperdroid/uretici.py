# -*- coding: utf-8 -*-
"""Test/eğitim amaçlı sentetik APK üreticisi (saf Python).

Gerçek bir zararlı İÇERMEZ: üretilen APK'larda çalıştırılabilir kod yoktur (DEX'teki
sınıfların govdesi boştur). Amaç, AlperDroid'in ayrıştırıcılarını ve tespit kurallarını
internet ve gerçek zararlı örneği olmadan sınamak ve eğitimde göstermektir.

Üretilen APK şunları içerir:
  * İkili (AXML) AndroidManifest.xml: dize havuzu, kaynak haritası, ad alanı, öğeler
  * Küçük ama biçimsel olarak geçerli bir classes.dex (string/type/proto/method/class
    tabloları, map_list, doğru Adler32 sağlaması ve SHA-1 imzası)
  * v1 (JAR) imzası: META-INF/MANIFEST.MF + CERT.SF + CERT.RSA (PKCS#7 SignedData).
    Anahtar saf Python ile üretilen RSA anahtarıdır; sertifika öz-imzalı X.509 v3'tür.

Profiller: temiz, reklamli, casus (stalkerware benzeri), banka (bankacılık trojanı benzeri).
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import io
import random
import struct
import zipfile
import zlib

# ===========================================================================
# 1) İkili XML (AXML) yazıcı
# ===========================================================================
ANDROID_NS = "http://schemas.android.com/apk/res/android"
# Android öznitelik adı -> kaynak kimliği (public.xml)
ATTR_KIMLIK = {
    "label": 0x01010001, "icon": 0x01010002, "name": 0x01010003, "permission": 0x01010006,
    "protectionLevel": 0x01010009, "debuggable": 0x0101000F, "exported": 0x01010010,
    "process": 0x01010011, "excludeFromRecents": 0x01010017, "authorities": 0x01010018,
    "grantUriPermissions": 0x0101001B, "priority": 0x0101001C, "enabled": 0x0101000E,
    "resource": 0x01010025, "value": 0x01010024, "scheme": 0x01010027, "host": 0x01010028,
    "minSdkVersion": 0x0101020C, "versionCode": 0x0101021B, "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270, "maxSdkVersion": 0x01010271, "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC, "testOnly": 0x01010272,
}

T_STRING, T_INT_DEC, T_INT_BOOL = 0x03, 0x10, 0x12


class Dugum:
    """Basit XML düğümü: Dugum("manifest", {"package": "x"}, [cocuklar])."""

    def __init__(self, etiket, oznitelikler=None, cocuklar=None):
        self.etiket = etiket
        self.oznitelikler = dict(oznitelikler or {})
        self.cocuklar = list(cocuklar or [])

    def ekle(self, *cocuklar):
        self.cocuklar.extend(cocuklar)
        return self


def _hepsi(d):
    yield d
    for c in d.cocuklar:
        yield from _hepsi(c)


def axml_yaz(kok: Dugum) -> bytes:
    """Dugum ağacını Android ikili XML biçimine çevirir."""
    # --- Dize havuzu: önce kaynak kimliği olan android öznitelik adları (sırası önemli) ---
    android_adlar = []
    diger = []

    def dz(s):
        if s not in diger and s not in android_adlar:
            diger.append(s)

    for d in _hepsi(kok):
        for anahtar, deger in d.oznitelikler.items():
            if anahtar.startswith("android:"):
                ad = anahtar[8:]
                if ad in ATTR_KIMLIK:
                    if ad not in android_adlar:
                        android_adlar.append(ad)
                else:
                    dz(ad)
            else:
                dz(anahtar)
            if isinstance(deger, str):
                dz(deger)
        dz(d.etiket)
    dz("android")
    dz(ANDROID_NS)
    dizeler = android_adlar + [s for s in diger if s not in android_adlar]
    indeks = {s: i for i, s in enumerate(dizeler)}

    def havuz():
        ofsetler, govde = [], bytearray()
        for s in dizeler:
            ofsetler.append(len(govde))
            u = s.encode("utf-16-le")
            n = len(u) // 2
            if n > 0x7FFF:
                govde += struct.pack("<HH", 0x8000 | (n >> 16), n & 0xFFFF)
            else:
                govde += struct.pack("<H", n)
            govde += u + b"\x00\x00"
        while len(govde) % 4:
            govde += b"\x00"
        baslik = 28
        dize_bas = baslik + 4 * len(dizeler)
        toplam = dize_bas + len(govde)
        return (struct.pack("<HHIIIIII", 0x0001, baslik, toplam, len(dizeler), 0, 0, dize_bas, 0)
                + struct.pack("<%dI" % len(dizeler), *ofsetler) + bytes(govde))

    parcalar = [havuz()]
    kimlikler = [ATTR_KIMLIK[a] for a in android_adlar]
    parcalar.append(struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(kimlikler)) +
                    struct.pack("<%dI" % len(kimlikler), *kimlikler))
    YOK = 0xFFFFFFFF
    satir = [1]

    def ns_parca(tip):
        return struct.pack("<HHIII", tip, 16, 24, satir[0], YOK) + struct.pack("<II", indeks["android"],
                                                                              indeks[ANDROID_NS])

    parcalar.append(ns_parca(0x0100))

    def oge(d):
        oz = []
        for anahtar, deger in d.oznitelikler.items():
            if anahtar.startswith("android:"):
                ns, ad = indeks[ANDROID_NS], indeks[anahtar[8:]]
            else:
                ns, ad = YOK, indeks[anahtar]
            if isinstance(deger, bool):
                ham, tip, veri = YOK, T_INT_BOOL, 0xFFFFFFFF if deger else 0
            elif isinstance(deger, int):
                ham, tip, veri = YOK, T_INT_DEC, deger & 0xFFFFFFFF
            else:
                ham = indeks[deger]
                tip, veri = T_STRING, ham
            oz.append((ns, ad, ham, tip, veri))
        # Android öznitelikleri kaynak kimliğine göre sıralı bekler
        oz.sort(key=lambda o: (kimlikler[o[1]] if o[1] < len(kimlikler) else 0x7FFFFFFF, o[1]))
        govde = struct.pack("<IIHHHHHH", YOK, indeks[d.etiket], 20, 20, len(oz), 0, 0, 0)
        for ns, ad, ham, tip, veri in oz:
            govde += struct.pack("<IIIHBBI", ns, ad, ham, 8, 0, tip, veri)
        satir[0] += 1
        bas = struct.pack("<HHIII", 0x0102, 16, 16 + len(govde), satir[0], YOK) + govde
        ic = b"".join(oge(c) for c in d.cocuklar)
        satir[0] += 1
        son = struct.pack("<HHIII", 0x0103, 16, 24, satir[0], YOK) + struct.pack("<II", YOK, indeks[d.etiket])
        return bas + ic + son

    parcalar.append(oge(kok))
    parcalar.append(ns_parca(0x0101))
    govde = b"".join(parcalar)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(govde)) + govde


# ===========================================================================
# 2) DEX yazıcı
# ===========================================================================
def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _mutf8(s: str) -> bytes:
    """Java 'Modified UTF-8' kodlaması (NUL -> C0 80, BMP dışı -> vekil çiftleri)."""
    birimler = struct.unpack("<%dH" % (len(s.encode("utf-16-le")) // 2), s.encode("utf-16-le"))
    out = bytearray()
    for u in birimler:
        if 0 < u < 0x80:
            out.append(u)
        elif u < 0x800:
            out += bytes((0xC0 | (u >> 6), 0x80 | (u & 0x3F)))
        else:
            out += bytes((0xE0 | (u >> 12), 0x80 | ((u >> 6) & 0x3F), 0x80 | (u & 0x3F)))
    return bytes(out), len(birimler)


def dex_yaz(siniflar, metotlar=(), dizeler=()) -> bytes:
    """Biçimsel olarak geçerli, kodsuz bir DEX dosyası üretir.

    siniflar : tanımlanacak sınıflar, 'Lcom/ornek/Sinif;' biçiminde
    metotlar : (sınıf tanımlayıcısı, metot adı) çiftleri (method_ids tablosuna girer)
    dizeler  : sabit dize havuzuna eklenecek ek dizeler (URL, komut, paket adı...)
    """
    NESNE = "Ljava/lang/Object;"
    tip_kume = set(siniflar) | {c for c, _ in metotlar} | {"V", NESNE}
    dize_kume = set(tip_kume) | {m for _, m in metotlar} | set(dizeler) | {"V"}
    dize_liste = sorted(dize_kume, key=lambda s: s.encode("utf-16-be"))
    d_i = {s: i for i, s in enumerate(dize_liste)}
    tip_liste = sorted(tip_kume, key=lambda t: d_i[t])
    t_i = {t: i for i, t in enumerate(tip_liste)}
    met_liste = sorted({(t_i[c], d_i[m]) for c, m in metotlar})
    sinif_liste = sorted(set(siniflar), key=lambda t: t_i[t])

    n_s, n_t, n_p, n_m, n_c = len(dize_liste), len(tip_liste), 1, len(met_liste), len(sinif_liste)
    ofs = 0x70
    s_ofs = ofs
    ofs += 4 * n_s
    t_ofs = ofs
    ofs += 4 * n_t
    p_ofs = ofs
    ofs += 12 * n_p
    m_ofs = ofs
    ofs += 8 * n_m
    c_ofs = ofs
    ofs += 32 * n_c
    veri_ofs = ofs
    dize_veri = bytearray()
    dize_ofsetleri = []
    for s in dize_liste:
        dize_ofsetleri.append(veri_ofs + len(dize_veri))
        b, n = _mutf8(s)
        dize_veri += _uleb(n) + b + b"\x00"
    while (veri_ofs + len(dize_veri)) % 4:
        dize_veri += b"\x00"
    map_ofs = veri_ofs + len(dize_veri)
    harita = [(0x0000, 1, 0), (0x0001, n_s, s_ofs), (0x0002, n_t, t_ofs), (0x0003, n_p, p_ofs)]
    if n_m:
        harita.append((0x0005, n_m, m_ofs))
    if n_c:
        harita.append((0x0006, n_c, c_ofs))
    harita += [(0x2002, n_s, veri_ofs), (0x1000, 1, map_ofs)]
    map_veri = struct.pack("<I", len(harita)) + b"".join(struct.pack("<HHII", t, 0, n, o) for t, n, o in harita)
    dosya_boyu = map_ofs + len(map_veri)
    veri_boyu = dosya_boyu - veri_ofs

    g = bytearray()
    g += struct.pack("<%dI" % n_s, *dize_ofsetleri)
    g += struct.pack("<%dI" % n_t, *[d_i[t] for t in tip_liste])
    g += struct.pack("<III", d_i["V"], t_i["V"], 0)  # proto: ()V
    for ci, ni in met_liste:
        g += struct.pack("<HHI", ci, 0, ni)
    for t in sinif_liste:
        g += struct.pack("<IIIIIIII", t_i[t], 0x0001, t_i[NESNE], 0, 0xFFFFFFFF, 0, 0, 0)
    g += dize_veri + map_veri

    baslik = bytearray(0x70)
    baslik[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", baslik, 32, dosya_boyu, 0x70, 0x12345678)
    struct.pack_into("<17I", baslik, 0x2C,
                     0, 0, map_ofs, n_s, s_ofs, n_t, t_ofs, n_p, p_ofs, 0, 0, n_m, m_ofs if n_m else 0,
                     n_c, c_ofs if n_c else 0, veri_boyu, veri_ofs)
    veri = baslik[:0x70] + g
    veri = bytearray(veri[:dosya_boyu])
    veri[12:32] = hashlib.sha1(bytes(veri[32:])).digest()
    struct.pack_into("<I", veri, 8, zlib.adler32(bytes(veri[12:])) & 0xFFFFFFFF)
    return bytes(veri)


# ===========================================================================
# 3) DER / X.509 / PKCS#7 + saf Python RSA
# ===========================================================================
def _uz(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(etiket, icerik):
    return bytes([etiket]) + _uz(len(icerik)) + icerik


def _seq(*p):
    return _der(0x30, b"".join(p))


def _set(*p):
    return _der(0x31, b"".join(sorted(p)))


def _int(n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True)
    return _der(0x02, b)


def _oid(s):
    p = [int(x) for x in s.split(".")]
    out = bytearray([40 * p[0] + p[1]])
    for x in p[2:]:
        parca = [x & 0x7F]
        x >>= 7
        while x:
            parca.append(0x80 | (x & 0x7F))
            x >>= 7
        out += bytes(reversed(parca))
    return _der(0x06, bytes(out))


NULL = b"\x05\x00"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED = "1.2.840.113549.1.7.2"
AD_OIDLERI = {"C": "2.5.4.6", "ST": "2.5.4.8", "L": "2.5.4.7", "O": "2.5.4.10", "OU": "2.5.4.11", "CN": "2.5.4.3"}


def _ad(ciftler):
    rdn = []
    for k, v in ciftler:
        etiket = 0x13 if k == "C" else 0x0C  # PrintableString / UTF8String
        rdn.append(_set(_seq(_oid(AD_OIDLERI[k]), _der(etiket, v.encode("utf-8")))))
    return _seq(*rdn)


def _zaman(t: _dt.datetime):
    if t.year < 2050:
        return _der(0x17, t.strftime("%y%m%d%H%M%SZ").encode())
    return _der(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def _asal_mi(n, rnd):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(24):
        a = rnd.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _asal(bit, rnd):
    while True:
        n = rnd.getrandbits(bit) | (1 << (bit - 1)) | (1 << (bit - 2)) | 1
        if _asal_mi(n, rnd):
            return n


class RSAAnahtari:
    """Saf Python RSA anahtarı (yalnızca test imzası için; gerçek gizli anahtar saklamayın)."""

    def __init__(self, bit=2048, tohum=None):
        rnd = random.Random(tohum) if tohum is not None else random.SystemRandom()
        e = 65537
        while True:
            p, q = _asal(bit // 2, rnd), _asal(bit - bit // 2, rnd)
            if p == q:
                continue
            phi = (p - 1) * (q - 1)
            n = p * q
            if n.bit_length() == bit and phi % e:
                break
        self.n, self.e, self.d = n, e, pow(e, -1, phi)
        self.bit = bit

    def imzala(self, veri: bytes) -> bytes:
        """RSASSA-PKCS1-v1_5 + SHA-256."""
        ozet = _seq(_seq(_oid(OID_SHA256), NULL), _der(0x04, hashlib.sha256(veri).digest()))
        k = (self.n.bit_length() + 7) // 8
        em = b"\x00\x01" + b"\xff" * (k - len(ozet) - 3) + b"\x00" + ozet
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(k, "big")

    def dogrula(self, veri: bytes, imza: bytes) -> bool:
        k = (self.n.bit_length() + 7) // 8
        em = pow(int.from_bytes(imza, "big"), self.e, self.n).to_bytes(k, "big")
        return em.endswith(hashlib.sha256(veri).digest()) and em[:2] == b"\x00\x01"

    def spki(self):
        return _seq(_seq(_oid(OID_RSA), NULL), _der(0x03, b"\x00" + _seq(_int(self.n), _int(self.e))))


def oz_imzali_sertifika(anahtar: RSAAnahtari, sahip, baslangic=None, gun=9125, seri=None):
    """Öz-imzalı X.509 v3 sertifika DER'i ve (yayıncı adı DER'i, seri no) döndürür."""
    baslangic = baslangic or _dt.datetime(2020, 1, 1, tzinfo=_dt.timezone.utc)
    bitis = baslangic + _dt.timedelta(days=gun)
    seri = seri if seri is not None else (anahtar.n % (1 << 63)) | 1
    ad = _ad(sahip)
    alg = _seq(_oid(OID_SHA256_RSA), NULL)
    tbs = _seq(_der(0xA0, _int(2)), _int(seri), alg, ad, _seq(_zaman(baslangic), _zaman(bitis)), ad, anahtar.spki())
    imza = anahtar.imzala(tbs)
    return _seq(tbs, alg, _der(0x03, b"\x00" + imza)), ad, seri


def pem_oku(metin: str) -> bytes:
    """PEM metnindeki ilk sertifikanın DER baytları."""
    govde = metin.split("-----BEGIN CERTIFICATE-----", 1)[1].split("-----END CERTIFICATE-----", 1)[0]
    return base64.b64decode("".join(govde.split()))


def _sertifika_yayinci_seri(der: bytes):
    from .bicimler.asn1 import oku as asn1_oku
    tbs = asn1_oku(der).cocuklar()[0].cocuklar()
    i = 1 if tbs[0].sinif == 2 and tbs[0].etiket == 0 else 0
    return tbs[i + 2].ham, int.from_bytes(tbs[i].deger, "big", signed=True)


def pkcs7_imza(sert_der: bytes, yayinci_der: bytes, seri: int, imza: bytes) -> bytes:
    """Ayrık (detached) PKCS#7 SignedData: apksigner'ın META-INF/CERT.RSA biçimi."""
    alg = _seq(_oid(OID_SHA256), NULL)
    imzalayan = _seq(_int(1), _seq(yayinci_der, _int(seri)), alg, _seq(_oid(OID_RSA), NULL), _der(0x04, imza))
    sd = _seq(_int(1), _set(alg), _seq(_oid(OID_DATA)), _der(0xA0, sert_der), _set(imzalayan))
    return _seq(_oid(OID_SIGNED), _der(0xA0, sd))


# ===========================================================================
# 4) APK birleştirme + v1 (JAR) imzası
# ===========================================================================
def _mf_bolum(ad: str, ozet_b64: str) -> bytes:
    return ("Name: %s\r\nSHA-256-Digest: %s\r\n\r\n" % (ad, ozet_b64)).encode("utf-8")


def _b64sha(b: bytes) -> str:
    return base64.b64encode(hashlib.sha256(b).digest()).decode()


def apk_paketle(dosyalar: dict, anahtar: RSAAnahtari = None, sahip=None, baslangic=None,
                sertifika_der: bytes = None, imzala: bool = True) -> bytes:
    """{yol: bayt} sözlüğünden v1 imzalı APK baytları üretir.

    sertifika_der verilirse (ör. AOSP testkey) o sertifika gömülür; gizli anahtarı elimizde
    olmadığından imza alanı rastgele baytlardır (AlperDroid kriptografik doğrulama yapmaz).
    """
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w", zipfile.ZIP_DEFLATED) as zf:
        def yaz(ad, veri, depola=False):
            bilgi = zipfile.ZipInfo(ad, date_time=(2026, 1, 1, 0, 0, 0))
            bilgi.compress_type = zipfile.ZIP_STORED if depola else zipfile.ZIP_DEFLATED
            bilgi.external_attr = 0o644 << 16
            zf.writestr(bilgi, veri)

        for ad in sorted(dosyalar, key=lambda a: (a != "AndroidManifest.xml", a)):
            yaz(ad, dosyalar[ad], depola=ad == "resources.arsc")
        if imzala:
            ana = b"Manifest-Version: 1.0\r\nCreated-By: AlperDroid uretici\r\n\r\n"
            bolumler = [(ad, _mf_bolum(ad, _b64sha(v))) for ad, v in sorted(dosyalar.items())]
            mf = ana + b"".join(b for _, b in bolumler)
            sf = ("Signature-Version: 1.0\r\nCreated-By: AlperDroid uretici\r\nSHA-256-Digest-Manifest: %s\r\n"
                  "X-Android-APK-Signed: 1\r\n\r\n" % _b64sha(mf)).encode()
            sf += b"".join(("Name: %s\r\nSHA-256-Digest: %s\r\n\r\n" % (ad, _b64sha(b))).encode("utf-8")
                           for ad, b in bolumler)
            if sertifika_der:
                yayinci, seri = _sertifika_yayinci_seri(sertifika_der)
                imza = bytes(random.Random(len(sf)).getrandbits(8) for _ in range(256))
                sert = sertifika_der
            else:
                anahtar = anahtar or RSAAnahtari(2048)
                sert, yayinci, seri = oz_imzali_sertifika(anahtar, sahip or [("CN", "AlperDroid Test")],
                                                         baslangic=baslangic)
                imza = anahtar.imzala(sf)
            yaz("META-INF/MANIFEST.MF", mf)
            yaz("META-INF/CERT.SF", sf)
            yaz("META-INF/CERT.RSA", pkcs7_imza(sert, yayinci, seri, imza))
    return tampon.getvalue()


# ===========================================================================
# 5) Profiller
# ===========================================================================
def _sinif(paket, ad):
    return "L%s/%s;" % (paket.replace(".", "/"), ad)


def _izin(ad):
    return Dugum("uses-permission", {"android:name": ad if "." in ad else "android.permission." + ad})


def _bilesen(tur, ad, eylemler=(), kategoriler=(), **oz):
    d = Dugum(tur, dict({"android:name": ad}, **{("android:" + k): v for k, v in oz.items()}))
    if eylemler:
        f = Dugum("intent-filter")
        if "priority" in oz:
            f.oznitelikler["android:priority"] = oz["priority"]
            d.oznitelikler.pop("android:priority", None)
        for e in eylemler:
            f.ekle(Dugum("action", {"android:name": e}))
        for k in kategoriler:
            f.ekle(Dugum("category", {"android:name": k}))
        d.ekle(f)
    return d


MAIN = "android.intent.action.MAIN"
LAUNCHER = "android.intent.category.LAUNCHER"


def _manifest(paket, etiket, surum, min_sdk, hedef_sdk, izinler, bilesenler, **uyg):
    kok = Dugum("manifest", {"android:versionCode": surum[0], "android:versionName": surum[1], "package": paket})
    kok.ekle(Dugum("uses-sdk", {"android:minSdkVersion": min_sdk, "android:targetSdkVersion": hedef_sdk}))
    for i in izinler:
        kok.ekle(_izin(i))
    a = Dugum("application", dict({"android:label": etiket}, **{("android:" + k): v for k, v in uyg.items()}))
    a.ekle(*bilesenler)
    kok.ekle(a)
    return kok


def _profil_temiz():
    p = "tr.alperdroid.notdefteri"
    m = _manifest(p, "Not Defteri", (12, "1.2.0"), 26, 35, ["INTERNET", "POST_NOTIFICATIONS"],
                  [_bilesen("activity", p + ".AnaEtkinlik", [MAIN], [LAUNCHER], exported=True),
                   _bilesen("activity", p + ".AyarlarEtkinligi", exported=False)],
                  allowBackup=False, usesCleartextTraffic=False)
    siniflar = [_sinif(p, s) for s in ("AnaEtkinlik", "AyarlarEtkinligi", "NotDeposu", "Not")]
    metotlar = [("Landroid/app/Activity;", "onCreate"), (_sinif(p, "NotDeposu"), "kaydet"),
                (_sinif(p, "NotDeposu"), "listele")]
    dizeler = ["https://alperdroid.github.io/notdefteri/gizlilik", "notlar.db", "Not kaydedildi"]
    return m, siniflar, metotlar, dizeler, {"sahip": [("C", "TR"), ("O", "AlperDroid"), ("CN", "Not Defteri")]}


def _profil_reklamli():
    p = "tr.alperdroid.fenerlamba"
    m = _manifest(p, "Süper Fener", (40, "4.0"), 23, 34,
                  ["INTERNET", "ACCESS_NETWORK_STATE", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
                   "READ_PHONE_STATE", "com.google.android.gms.permission.AD_ID"],
                  [_bilesen("activity", p + ".AnaEtkinlik", [MAIN], [LAUNCHER], exported=True)],
                  allowBackup=True, usesCleartextTraffic=True)
    siniflar = [_sinif(p, "AnaEtkinlik"), _sinif(p, "Fener"),
                "Lcom/facebook/ads/AdView;", "Lcom/appsflyer/AppsFlyerLib;",
                "Lcom/google/android/gms/ads/AdView;", "Lcom/google/firebase/analytics/FirebaseAnalytics;",
                "Lcom/unity3d/ads/UnityAds;", "Lcom/ironsource/mediationsdk/IronSource;",
                "Lcom/applovin/sdk/AppLovinSdk;", "Lcom/adjust/sdk/Adjust;", "Lcom/flurry/android/FlurryAgent;"]
    metotlar = [("Landroid/app/Activity;", "onCreate"),
                ("Landroid/telephony/TelephonyManager;", "getDeviceId"),
                ("Landroid/location/LocationManager;", "requestLocationUpdates"),
                ("Landroid/content/pm/PackageManager;", "getInstalledPackages")]
    dizeler = ["http://reklam.alperdroid-ornek.com/v1/goster", "AIzaSyD-ornekAnahtar0123456789abcdefghi"]
    return m, siniflar, metotlar, dizeler, {"sahip": [("C", "TR"), ("CN", "Fener Studio")]}


def _profil_casus():
    from .veri.stalkerware import STALKERWARE
    p = next(pk for aile, _d, paketler, _s, _c in STALKERWARE if aile == "TheTruthSpy"
             for pk in paketler if pk == "com.systemservice")
    izinler = ["INTERNET", "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG", "READ_CONTACTS", "RECORD_AUDIO",
               "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "CAMERA", "READ_PHONE_STATE",
               "PROCESS_OUTGOING_CALLS", "RECEIVE_BOOT_COMPLETED", "SYSTEM_ALERT_WINDOW", "QUERY_ALL_PACKAGES",
               "READ_EXTERNAL_STORAGE", "WAKE_LOCK", "FOREGROUND_SERVICE", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"]
    bilesenler = [
        _bilesen("activity", p + ".Kurulum", exported=False, excludeFromRecents=True),
        _bilesen("service", p + ".Erisim", ["android.accessibilityservice.AccessibilityService"],
                 permission="android.permission.BIND_ACCESSIBILITY_SERVICE", exported=True),
        _bilesen("service", p + ".Bildirim", ["android.service.notification.NotificationListenerService"],
                 permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", exported=True),
        _bilesen("receiver", p + ".Acilis", ["android.intent.action.BOOT_COMPLETED"], exported=True),
        _bilesen("receiver", p + ".SmsAlici", ["android.provider.Telephony.SMS_RECEIVED"], exported=True,
                 priority=999),
        _bilesen("receiver", p + ".Arama", ["android.intent.action.NEW_OUTGOING_CALL",
                                            "android.intent.action.PHONE_STATE"], exported=True),
        _bilesen("receiver", p + ".Yonetici", ["android.app.action.DEVICE_ADMIN_ENABLED"],
                 permission="android.permission.BIND_DEVICE_ADMIN", exported=True),
        _bilesen("provider", p + ".Veri", authorities=p + ".veri", exported=True),
    ]
    m = _manifest(p, "System Service", (7, "7.0"), 19, 22, izinler, bilesenler,
                  debuggable=True, allowBackup=True, usesCleartextTraffic=True)
    siniflar = [_sinif(p, s) for s in ("Kurulum", "Erisim", "Bildirim", "Acilis", "SmsAlici", "Arama", "Yonetici",
                                       "Veri", "Yukleyici")]
    metotlar = [
        ("Landroid/telephony/SmsManager;", "sendTextMessage"),
        ("Landroid/content/BroadcastReceiver;", "abortBroadcast"),
        ("Ldalvik/system/DexClassLoader;", "<init>"),
        ("Ljava/lang/Runtime;", "exec"),
        ("Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction"),
        ("Landroid/app/admin/DevicePolicyManager;", "lockNow"),
        ("Landroid/telephony/TelephonyManager;", "getDeviceId"),
        ("Landroid/content/ClipboardManager;", "getPrimaryClip"),
        ("Landroid/content/pm/PackageManager;", "setComponentEnabledSetting"),
        ("Landroid/media/MediaRecorder;", "setAudioSource"),
        ("Landroid/service/notification/NotificationListenerService;", "cancelNotification"),
        ("Landroid/provider/Settings$Secure;", "putString"),
    ]
    dizeler = [
        "https://api.telegram.org/bot",
        "http://protocol-a.thetruthspy.com/api/upload",
        "http://casus-ornek.duckdns.org/gate.php",
        "su -c", "pm grant ", "/system/xbin/su", "/system/bin/su", "/sbin/su",
        "content://sms/inbox", "content://call_log/calls",
        "keylogger", "hide_app_icon", "upload_sms", "call_recording",
    ]
    return m, siniflar, metotlar, dizeler, {"sahip": [("CN", "Android Debug"), ("O", "Android"), ("C", "US")],
                                            "bit": 1024}


def _profil_banka():
    from .veri.bankalar import TURK_BANKALARI
    p = "com.guncelleme.mobil.k7"
    izinler = ["INTERNET", "RECEIVE_SMS", "READ_SMS", "SEND_SMS", "SYSTEM_ALERT_WINDOW", "QUERY_ALL_PACKAGES",
               "REQUEST_INSTALL_PACKAGES", "READ_PHONE_STATE", "CALL_PHONE", "RECEIVE_BOOT_COMPLETED"]
    bilesenler = [
        _bilesen("activity", p + ".Giris", [MAIN], [LAUNCHER], exported=True),
        _bilesen("activity", p + ".SahteEkran", exported=False),
        _bilesen("service", p + ".Erisim", ["android.accessibilityservice.AccessibilityService"],
                 permission="android.permission.BIND_ACCESSIBILITY_SERVICE", exported=True),
        _bilesen("receiver", p + ".Sms", ["android.provider.Telephony.SMS_RECEIVED"], exported=True, priority=1000),
    ]
    m = _manifest(p, "Ziraat Mobil Güncelleme", (3, "3.1"), 24, 30, izinler, bilesenler, allowBackup=True)
    siniflar = [_sinif(p, s) for s in ("Giris", "SahteEkran", "Erisim", "Sms")]
    metotlar = [("Landroid/accessibilityservice/AccessibilityService;", "dispatchGesture"),
                ("Landroid/accessibilityservice/AccessibilityService;", "performGlobalAction"),
                ("Landroid/telephony/SmsManager;", "sendTextMessage"),
                ("Ldalvik/system/InMemoryDexClassLoader;", "<init>")]
    dizeler = list(TURK_BANKALARI)[:9] + ["http://panel-ornek.hopto.org/inject.php", "*21*905001112233#"]
    return m, siniflar, metotlar, dizeler, {"sahip": [("CN", "Unknown")], "bit": 2048,
                                            "baslangic": "yeni"}


PROFILLER = {
    "temiz": (_profil_temiz, "Temiz örnek: az izin, izleyici yok, güvenli manifest"),
    "reklamli": (_profil_reklamli, "Reklam/izleyici dolu fener uygulaması (gizlilik riski)"),
    "casus": (_profil_casus, "Stalkerware benzeri: bilinen paket adı, SMS/arama/konum, erişilebilirlik, C2"),
    "banka": (_profil_banka, "Bankacılık trojanı benzeri: marka taklidi, banka hedef listesi, overlay"),
}

_ANAHTAR_ONBELLEK = {}


def anahtar_al(bit=2048, tohum=None):
    """Aynı süreçte tekrar tekrar anahtar üretmemek için önbellekli RSA anahtarı."""
    k = (bit, tohum)
    if k not in _ANAHTAR_ONBELLEK:
        _ANAHTAR_ONBELLEK[k] = RSAAnahtari(bit, tohum)
    return _ANAHTAR_ONBELLEK[k]


def ornek_apk(profil="temiz", hedef=None, tohum=None, sertifika_der=None, ek_dosyalar=None,
              imzala=True, zip_hile=False) -> bytes:
    """Seçilen profilde sentetik APK üretir. hedef verilirse dosyaya da yazar.

    tohum     : RSA anahtarını belirleyici (tekrarlanabilir) üretmek için tamsayı
    sertifika_der : gömülecek hazır sertifika (ör. AOSP testkey); verilirse anahtar üretilmez
    ek_dosyalar   : {yol: bayt} APK'ya eklenecek ek dosyalar (assets/ vb.)
    zip_hile      : bir girdiye sahte 'şifreli' bayrağı koyar (analiz-karşıtı ZIP hilesi testi)
    """
    if profil not in PROFILLER:
        raise ValueError("Bilinmeyen profil: %s (seçenekler: %s)" % (profil, ", ".join(PROFILLER)))
    manifest, siniflar, metotlar, dizeler, imza = PROFILLER[profil][0]()
    dosyalar = {"AndroidManifest.xml": axml_yaz(manifest), "classes.dex": dex_yaz(siniflar, metotlar, dizeler)}
    if ek_dosyalar:
        dosyalar.update(ek_dosyalar)
    baslangic = None
    if imza.get("baslangic") == "yeni":
        baslangic = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0) - _dt.timedelta(days=3)
    anahtar = None if sertifika_der else anahtar_al(imza.get("bit", 2048), tohum)
    veri = apk_paketle(dosyalar, anahtar=anahtar, sahip=imza["sahip"], baslangic=baslangic,
                       sertifika_der=sertifika_der, imzala=imzala)
    if zip_hile:
        veri = _sahte_sifre_bayragi(veri, "classes.dex")
    if hedef:
        with open(hedef, "wb") as f:
            f.write(veri)
    return veri


def _sahte_sifre_bayragi(veri: bytes, ad: str) -> bytes:
    """Merkezi dizindeki girdiye 'şifreli' (bit 0) bayrağı koyar; Android bunu yok sayar."""
    b = bytearray(veri)
    hedef = ad.encode()
    i = b.find(b"PK\x01\x02")
    while i >= 0:
        ad_boy = struct.unpack_from("<H", b, i + 28)[0]
        if bytes(b[i + 46:i + 46 + ad_boy]) == hedef:
            bayrak = struct.unpack_from("<H", b, i + 8)[0]
            struct.pack_into("<H", b, i + 8, bayrak | 1)
            break
        i = b.find(b"PK\x01\x02", i + 4)
    return bytes(b)
