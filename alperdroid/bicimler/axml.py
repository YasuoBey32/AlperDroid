# -*- coding: utf-8 -*-
"""Android ikili XML (AXML) çözücüsü.

APK içindeki AndroidManifest.xml ve res/xml/*.xml dosyaları düz metin değil,
"Android Binary XML" biçimindedir. Bu modül, androguard gibi dış kütüphanelere
ihtiyaç duymadan bu biçimi saf Python ile çözer.

Biçim özeti (frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h):

    ResChunk_header { u16 tip; u16 baslik_boyu; u32 toplam_boy; }

    0x0003  RES_XML_TYPE              -> dosyanın kendisi
    0x0001  RES_STRING_POOL_TYPE      -> dize havuzu (UTF-8 veya UTF-16)
    0x0180  RES_XML_RESOURCE_MAP_TYPE -> öznitelik adı -> android kaynak kimliği
    0x0100  START_NAMESPACE
    0x0101  END_NAMESPACE
    0x0102  START_ELEMENT
    0x0103  END_ELEMENT
    0x0104  CDATA

Kötü amaçlı yazılımlar analiz araçlarını bozmak için manifesti kasıtlı olarak
"bozuk" üretir (yanlış başlık boyu, fazladan öznitelik boyu, sahte dize sayısı...).
Android'in kendi ayrıştırıcısı bu hataları tolere ettiği için biz de toleranslı
davranıyoruz: mümkün olan her yerde okumayı sürdürüp uyarı topluyoruz.
"""
from __future__ import annotations

import struct

# --- Parça (chunk) tipleri -------------------------------------------------
RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# --- Res_value veri tipleri -----------------------------------------------
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_INT_COLOR_ARGB8 = 0x1C
TYPE_INT_COLOR_RGB8 = 0x1D
TYPE_INT_COLOR_ARGB4 = 0x1E
TYPE_INT_COLOR_RGB4 = 0x1F

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Öznitelik adı dizesi boş/karartılmış (obfuscated) olduğunda kaynak haritasındaki
# android kimliğinden gerçek adı bulmak için kullanılan tablo (public.xml).
ANDROID_OZNITELIKLER = {
    0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon",
    0x01010003: "name", 0x01010004: "manageSpaceActivity",
    0x01010005: "allowClearUserData", 0x01010006: "permission",
    0x01010007: "readPermission", 0x01010008: "writePermission",
    0x01010009: "protectionLevel", 0x0101000A: "permissionGroup",
    0x0101000B: "sharedUserId", 0x0101000C: "hasCode", 0x0101000D: "persistent",
    0x0101000E: "enabled", 0x0101000F: "debuggable", 0x01010010: "exported",
    0x01010011: "process", 0x01010012: "taskAffinity", 0x01010013: "multiprocess",
    0x01010014: "finishOnTaskLaunch", 0x01010015: "clearTaskOnLaunch",
    0x01010016: "stateNotNeeded", 0x01010017: "excludeFromRecents",
    0x01010018: "authorities", 0x01010019: "syncable", 0x0101001A: "initOrder",
    0x0101001B: "grantUriPermissions", 0x0101001C: "priority",
    0x0101001D: "launchMode", 0x0101001E: "screenOrientation",
    0x0101001F: "configChanges", 0x01010020: "description",
    0x01010021: "targetPackage", 0x01010022: "handleProfiling",
    0x01010023: "functionalTest", 0x01010024: "value", 0x01010025: "resource",
    0x01010026: "mimeType", 0x01010027: "scheme", 0x01010028: "host",
    0x01010029: "port", 0x0101002A: "path", 0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern", 0x0101002D: "action", 0x0101002E: "data",
    0x0101002F: "targetClass",
    0x01010202: "targetActivity", 0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion",
    0x01010272: "testOnly", 0x01010280: "allowBackup", 0x01010281: "glEsVersion",
    0x0101028E: "required", 0x010102B7: "installLocation",
    0x010103A9: "isolatedProcess", 0x010104EA: "extractNativeLibs",
    0x010104EC: "usesCleartextTraffic", 0x010104EE: "autoVerify",
    0x01010505: "directBootAware", 0x01010527: "networkSecurityConfig",
    0x01010572: "compileSdkVersion", 0x01010573: "compileSdkVersionCodename",
    0x01010599: "foregroundServiceType",
}


class AXMLHatasi(Exception):
    """AXML çözülemeyecek kadar bozuk olduğunda fırlatılır."""


# ---------------------------------------------------------------------------
# Dize havuzu
# ---------------------------------------------------------------------------
class DizeHavuzu:
    """ResStringPool çözücü. Hem AXML hem resources.arsc tarafından kullanılır."""

    UTF8_BAYRAGI = 1 << 8

    def __init__(self, veri: bytes, ofset: int):
        self.uyarilar = []
        (tip, baslik_boyu, boy, sayi, stil_sayisi, bayrak,
         dize_basi, stil_basi) = struct.unpack_from("<HHIIIIII", veri, ofset)
        if tip != RES_STRING_POOL_TYPE:
            raise AXMLHatasi("Dize havuzu beklenirken 0x%04x bulundu" % tip)
        self.boy = boy
        self.utf8 = bool(bayrak & self.UTF8_BAYRAGI)
        son = min(len(veri), ofset + boy)
        # Bazı zararlılar sahte (devasa) dize sayısı yazar; sayıyı sınırla.
        azami = max(0, (son - ofset - baslik_boyu) // 4)
        if sayi > azami:
            self.uyarilar.append("Dize sayısı (%d) parça boyunu aşıyor, %d ile sınırlandı" % (sayi, azami))
            sayi = azami
        ofs_bas = ofset + baslik_boyu
        self._ofsetler = struct.unpack_from("<%dI" % sayi, veri, ofs_bas) if sayi else ()
        self._veri = veri
        self._dize_bas = ofset + dize_basi
        self._son = son
        self._onbellek = {}

    def __len__(self):
        return len(self._ofsetler)

    def __getitem__(self, i: int) -> str:
        if i < 0 or i >= len(self._ofsetler):
            return ""
        s = self._onbellek.get(i)
        if s is None:
            try:
                s = self._oku(self._dize_bas + self._ofsetler[i])
            except Exception:  # bozuk dize -> boş
                s = ""
            self._onbellek[i] = s
        return s

    def hepsi(self):
        return [self[i] for i in range(len(self))]

    def _oku(self, p: int) -> str:
        v = self._veri
        if self.utf8:
            # utf16 uzunluğu (1-2 bayt) + utf8 uzunluğu (1-2 bayt) + bayt + \0
            n = v[p]
            p += 1
            if n & 0x80:
                p += 1
            n = v[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | v[p]
                p += 1
            ham = v[p:p + n]
            return ham.decode("utf-8", errors="replace")
        n = struct.unpack_from("<H", v, p)[0]
        p += 2
        if n & 0x8000:
            n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", v, p)[0]
            p += 2
        ham = v[p:p + n * 2]
        return ham.decode("utf-16-le", errors="replace")


# ---------------------------------------------------------------------------
# XML ağacı
# ---------------------------------------------------------------------------
class Oge:
    """Çözülmüş bir XML öğesi."""

    __slots__ = ("etiket", "oznitelikler", "cocuklar", "ebeveyn", "metin", "satir")

    def __init__(self, etiket: str, oznitelikler=None, ebeveyn=None, satir=0):
        self.etiket = etiket
        self.oznitelikler = oznitelikler if oznitelikler is not None else {}
        self.cocuklar = []
        self.ebeveyn = ebeveyn
        self.metin = ""
        self.satir = satir

    def al(self, ad: str, varsayilan=None):
        """Önce 'android:ad', sonra çıplak 'ad' özniteliğini döndürür."""
        if "android:" + ad in self.oznitelikler:
            return self.oznitelikler["android:" + ad]
        return self.oznitelikler.get(ad, varsayilan)

    def bul(self, etiket: str):
        return [c for c in self.cocuklar if c.etiket == etiket]

    def tumu(self, etiket: str):
        """Alt ağaçtaki tüm eşleşen öğeleri (derinlik öncelikli) döndürür."""
        sonuc = []
        yigin = list(reversed(self.cocuklar))
        while yigin:
            o = yigin.pop()
            if o.etiket == etiket:
                sonuc.append(o)
            yigin.extend(reversed(o.cocuklar))
        return sonuc

    def xml(self, girinti: int = 0) -> str:
        """Okunabilir XML metni üretir."""
        bosluk = "  " * girinti
        ozn = "".join(' %s="%s"' % (k, _kacis(str(v).lower() if isinstance(v, bool) else str(v)))
                      for k, v in self.oznitelikler.items())
        if not self.cocuklar and not self.metin:
            return "%s<%s%s/>\n" % (bosluk, self.etiket, ozn)
        parcalar = ["%s<%s%s>\n" % (bosluk, self.etiket, ozn)]
        if self.metin:
            parcalar.append("%s  %s\n" % (bosluk, _kacis(self.metin)))
        for c in self.cocuklar:
            parcalar.append(c.xml(girinti + 1))
        parcalar.append("%s</%s>\n" % (bosluk, self.etiket))
        return "".join(parcalar)

    def __repr__(self):
        return "<Oge %s %d öznitelik, %d çocuk>" % (self.etiket, len(self.oznitelikler), len(self.cocuklar))


def _kacis(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


class Referans(str):
    """@0x7f... biçiminde kaynak referansı. str olarak davranır, kimliği taşır."""

    def __new__(cls, kimlik: int, onek: str = "@"):
        o = str.__new__(cls, "%s0x%08x" % (onek, kimlik))
        o.kimlik = kimlik
        return o


def deger_coz(tip: int, veri: int, ham: str = None):
    """Res_value'yu Python değerine çevirir."""
    if tip == TYPE_STRING:
        return ham if ham is not None else ""
    if tip == TYPE_INT_BOOLEAN:
        return veri != 0
    if tip == TYPE_INT_DEC:
        return struct.unpack("<i", struct.pack("<I", veri))[0]
    if tip == TYPE_INT_HEX:
        return "0x%08x" % veri
    if tip in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE):
        return Referans(veri, "@")
    if tip == TYPE_ATTRIBUTE:
        return Referans(veri, "?")
    if tip == TYPE_FLOAT:
        return round(struct.unpack("<f", struct.pack("<I", veri))[0], 6)
    if tip == TYPE_DIMENSION:
        birimler = ("px", "dip", "sp", "pt", "in", "mm")
        return "%s%s" % (_karmasik(veri), birimler[veri & 0xF] if (veri & 0xF) < 6 else "")
    if tip == TYPE_FRACTION:
        return "%s%%" % (_karmasik(veri) * 100)
    if TYPE_INT_COLOR_ARGB8 <= tip <= TYPE_INT_COLOR_RGB4:
        return "#%08x" % veri
    if tip == TYPE_NULL:
        return None
    if ham is not None:
        return ham
    return "0x%08x" % veri


def _karmasik(veri: int) -> float:
    carpan = (1.0 / (1 << 8), 1.0 / (1 << 15), 1.0 / (1 << 23), 1.0 / (1 << 31))
    mantis = struct.unpack("<i", struct.pack("<I", veri & 0xFFFFFF00))[0]
    return round(mantis * carpan[(veri >> 4) & 3], 4)


# ---------------------------------------------------------------------------
# Ayrıştırıcı
# ---------------------------------------------------------------------------
class AXML:
    """İkili XML belgesini Oge ağacına dönüştürür.

    >>> belge = AXML(zip.read("AndroidManifest.xml"))
    >>> belge.kok.etiket
    'manifest'
    """

    def __init__(self, veri: bytes):
        self.uyarilar = []
        self.kok = None
        self.dizeler = None
        self.kaynak_haritasi = []
        self.ad_alanlari = {}
        self._coz(veri)

    def _coz(self, veri: bytes):
        if len(veri) < 8:
            raise AXMLHatasi("Dosya ikili XML olamayacak kadar küçük")
        tip, baslik_boyu, boy = struct.unpack_from("<HHI", veri, 0)
        if tip != RES_XML_TYPE:
            # Düz metin XML mi?
            if veri.lstrip()[:1] == b"<":
                raise AXMLHatasi("Bu dosya ikili değil, düz metin XML")
            self.uyarilar.append("Beklenmeyen dosya tipi 0x%04x (yine de denenecek)" % tip)
        if boy > len(veri) or boy < 8:
            self.uyarilar.append("Başlıktaki boy (%d) gerçek boydan (%d) farklı" % (boy, len(veri)))
            boy = len(veri)
        p = baslik_boyu if 8 <= baslik_boyu < 64 else 8
        yigin = []
        sanal_kok = Oge("#belge")
        gecerli = sanal_kok
        bekleyen_ns = []
        while p + 8 <= boy:
            try:
                ptip, pbaslik, pboy = struct.unpack_from("<HHI", veri, p)
            except struct.error:
                break
            if pboy < 8 or p + pboy > len(veri):
                self.uyarilar.append("Bozuk parça @%d (tip 0x%04x, boy %d); okuma durdu" % (p, ptip, pboy))
                break
            if ptip == RES_STRING_POOL_TYPE:
                self.dizeler = DizeHavuzu(veri, p)
                self.uyarilar.extend(self.dizeler.uyarilar)
            elif ptip == RES_XML_RESOURCE_MAP_TYPE:
                n = (pboy - pbaslik) // 4
                self.kaynak_haritasi = list(struct.unpack_from("<%dI" % n, veri, p + pbaslik))
            elif ptip == RES_XML_START_NAMESPACE_TYPE:
                onek_i, uri_i = struct.unpack_from("<II", veri, p + 16)
                onek, uri = self._dize(onek_i), self._dize(uri_i)
                self.ad_alanlari[uri] = onek
                bekleyen_ns.append((onek, uri))
            elif ptip == RES_XML_END_NAMESPACE_TYPE:
                pass
            elif ptip == RES_XML_START_ELEMENT_TYPE:
                satir = struct.unpack_from("<I", veri, p + 8)[0]
                oge = self._oge_oku(veri, p, pbaslik, pboy, satir)
                for onek, uri in bekleyen_ns:
                    if onek:
                        oge.oznitelikler.setdefault("xmlns:" + onek, uri)
                bekleyen_ns = []
                oge.ebeveyn = gecerli
                gecerli.cocuklar.append(oge)
                yigin.append(gecerli)
                gecerli = oge
            elif ptip == RES_XML_END_ELEMENT_TYPE:
                if yigin:
                    gecerli = yigin.pop()
            elif ptip == RES_XML_CDATA_TYPE:
                d_i = struct.unpack_from("<I", veri, p + 16)[0]
                gecerli.metin += self._dize(d_i)
            elif ptip == RES_NULL_TYPE:
                pass
            else:
                self.uyarilar.append("Bilinmeyen parça tipi 0x%04x @%d atlandı" % (ptip, p))
            p += pboy
        if self.dizeler is None:
            raise AXMLHatasi("Dize havuzu bulunamadı")
        if sanal_kok.cocuklar:
            self.kok = sanal_kok.cocuklar[0]
            self.kok.ebeveyn = None
        else:
            raise AXMLHatasi("Kök öğe bulunamadı")

    def _dize(self, i: int) -> str:
        if i == 0xFFFFFFFF or self.dizeler is None:
            return ""
        return self.dizeler[i]

    def _ad(self, i: int) -> str:
        """Öznitelik adını çözer; karartılmışsa kaynak haritasından tamamlar."""
        ad = self._dize(i)
        if i < len(self.kaynak_haritasi):
            kimlik = self.kaynak_haritasi[i]
            gercek = ANDROID_OZNITELIKLER.get(kimlik)
            if gercek and ad != gercek:
                if ad and ad.isidentifier():
                    # Ad mevcut ama kimlik başka bir şey söylüyor: Android kimliğe güvenir.
                    self.uyarilar.append("Öznitelik adı '%s' kimlik 0x%08x (%s) ile çelişiyor"
                                         % (ad, kimlik, gercek))
                ad = gercek
            elif not ad and kimlik:
                ad = "attr_0x%08x" % kimlik
        return ad

    def _oge_oku(self, veri, p, pbaslik, pboy, satir) -> Oge:
        ext = p + pbaslik
        ns_i, ad_i, oz_bas, oz_boy, oz_sayi = struct.unpack_from("<IIHHH", veri, ext)
        etiket = self._dize(ad_i)
        ns = self._dize(ns_i)
        if ns and ns in self.ad_alanlari and self.ad_alanlari[ns]:
            etiket = self.ad_alanlari[ns] + ":" + etiket
        if oz_boy < 20:
            self.uyarilar.append("Öznitelik boyu %d (<20) düzeltildi" % oz_boy)
            oz_boy = 20
        oge = Oge(etiket or "#isimsiz", satir=satir)
        q = ext + oz_bas
        son = p + pboy
        for _ in range(oz_sayi):
            if q + 20 > son:
                self.uyarilar.append("Öznitelik listesi parça sınırını aşıyor")
                break
            ans, aad, aham, _boy, _r, vtip, vveri = struct.unpack_from("<IIIHBBI", veri, q)
            q += oz_boy
            ad = self._ad(aad)
            ns_uri = self._dize(ans)
            onek = ""
            if ns_uri:
                onek = self.ad_alanlari.get(ns_uri) or ("android" if ns_uri == ANDROID_NS else "")
            tam = (onek + ":" + ad) if onek else ad
            ham = self._dize(aham) if aham != 0xFFFFFFFF else None
            oge.oznitelikler[tam] = deger_coz(vtip, vveri, ham)
        return oge

    def xml(self) -> str:
        return '<?xml version="1.0" encoding="utf-8"?>\n' + self.kok.xml()


def coz(veri: bytes) -> AXML:
    """Kısa yol: ikili XML baytlarını çöz."""
    return AXML(veri)
