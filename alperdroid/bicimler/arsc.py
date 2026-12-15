# -*- coding: utf-8 -*-
"""resources.arsc (derlenmiş kaynak tablosu) çözücüsü.

Manifestte uygulama adı çoğunlukla doğrudan yazılmaz, "@string/app_name" gibi
bir kaynak kimliğine (0x7f0e001b gibi) referans verilir. Bu modül kaynak
tablosunu okuyup bu kimlikleri gerçek değerlere çevirir.

Desteklenenler:
  * Genel dize havuzu (UTF-8 / UTF-16)
  * Paket, tip ve anahtar dize havuzları
  * Normal, seyrek (sparse, FLAG_SPARSE) ve 16-bit ofsetli (FLAG_OFFSET16) tip parçaları
  * Basit ve karmaşık (bag) girdiler, kompakt (FLAG_COMPACT) girdiler
  * Dil/ülke yapılandırması: varsayılan değer + Türkçe ("tr") değer
"""
from __future__ import annotations

import struct

from .axml import DizeHavuzu, deger_coz, TYPE_STRING, TYPE_REFERENCE, Referans

RES_TABLE_TYPE = 0x0002
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC_TYPE = 0x0202
RES_TABLE_LIBRARY_TYPE = 0x0203

FLAG_SPARSE = 0x01
FLAG_OFFSET16 = 0x02
GIRDI_KARMASIK = 0x0001
GIRDI_KOMPAKT = 0x0008
YOK = 0xFFFFFFFF


class Kaynak:
    """Tek bir yapılandırmadaki kaynak değeri."""

    __slots__ = ("kimlik", "tip", "anahtar", "dil", "ulke", "deger", "karmasik")

    def __init__(self, kimlik, tip, anahtar, dil, ulke, deger, karmasik=False):
        self.kimlik = kimlik
        self.tip = tip
        self.anahtar = anahtar
        self.dil = dil
        self.ulke = ulke
        self.deger = deger
        self.karmasik = karmasik


class KaynakTablosu:
    """resources.arsc ayrıştırıcısı."""

    def __init__(self, veri: bytes):
        self.uyarilar = []
        self.paketler = {}        # paket kimliği -> ad
        self.girdiler = {}        # kaynak kimliği -> [Kaynak, ...]
        self.anahtar_indeksi = {}  # "string/app_name" -> kimlik
        self.genel_dizeler = None
        self._coz(veri)

    # --- Okuma ---------------------------------------------------------
    def _coz(self, v: bytes):
        tip, baslik, boy = struct.unpack_from("<HHI", v, 0)
        if tip != RES_TABLE_TYPE:
            raise ValueError("resources.arsc değil (tip 0x%04x)" % tip)
        boy = min(boy, len(v))
        p = baslik
        while p + 8 <= boy:
            ptip, pbaslik, pboy = struct.unpack_from("<HHI", v, p)
            if pboy < 8:
                self.uyarilar.append("Bozuk parça @%d" % p)
                break
            if ptip == RES_STRING_POOL_TYPE:
                self.genel_dizeler = DizeHavuzu(v, p)
            elif ptip == RES_TABLE_PACKAGE_TYPE:
                try:
                    self._paket(v, p, pbaslik, pboy)
                except (struct.error, IndexError) as h:
                    self.uyarilar.append("Paket parçası okunamadı: %s" % h)
            p += pboy

    def _paket(self, v, p, pbaslik, pboy):
        pid = struct.unpack_from("<I", v, p + 8)[0]
        ad = v[p + 12:p + 12 + 256].decode("utf-16-le", errors="replace").split("\x00")[0]
        tip_ofs, _son_tip, anahtar_ofs = struct.unpack_from("<III", v, p + 268)
        self.paketler[pid] = ad
        tip_dizeleri = DizeHavuzu(v, p + tip_ofs) if tip_ofs else None
        anahtar_dizeleri = DizeHavuzu(v, p + anahtar_ofs) if anahtar_ofs else None
        q = p + pbaslik
        son = p + pboy
        while q + 8 <= son:
            ctip, cbaslik, cboy = struct.unpack_from("<HHI", v, q)
            if cboy < 8:
                break
            if ctip == RES_TABLE_TYPE_TYPE:
                try:
                    self._tip(v, q, cbaslik, cboy, pid, tip_dizeleri, anahtar_dizeleri)
                except (struct.error, IndexError) as h:
                    self.uyarilar.append("Tip parçası okunamadı: %s" % h)
            q += cboy

    def _tip(self, v, q, cbaslik, cboy, pid, tip_dizeleri, anahtar_dizeleri):
        tid, bayrak, _res, sayi, girdi_bas = struct.unpack_from("<BBHII", v, q + 8)
        cfg = q + 20
        dil = v[cfg + 8:cfg + 10]
        ulke = v[cfg + 10:cfg + 12]
        dil_s = _dil_coz(dil)
        ulke_s = _dil_coz(ulke)
        tip_adi = tip_dizeleri[tid - 1] if tip_dizeleri is not None else str(tid)
        ofs_bas = q + cbaslik
        cifitler = []
        if bayrak & FLAG_SPARSE:
            for i in range(sayi):
                idx, ofs = struct.unpack_from("<HH", v, ofs_bas + i * 4)
                cifitler.append((idx, ofs * 4))
        elif bayrak & FLAG_OFFSET16:
            for i in range(sayi):
                ofs = struct.unpack_from("<H", v, ofs_bas + i * 2)[0]
                if ofs != 0xFFFF:
                    cifitler.append((i, ofs * 4))
        else:
            ofsetler = struct.unpack_from("<%dI" % sayi, v, ofs_bas)
            cifitler = [(i, o) for i, o in enumerate(ofsetler) if o != YOK]
        taban = q + girdi_bas
        for idx, ofs in cifitler:
            e = taban + ofs
            if e + 8 > q + cboy:
                continue
            boy, bayr = struct.unpack_from("<HH", v, e)
            kimlik = (pid << 24) | (tid << 16) | idx
            if bayr & GIRDI_KOMPAKT:
                anahtar_i = boy
                vtip = bayr >> 8
                vveri = struct.unpack_from("<I", v, e + 4)[0]
                deger = self._deger(vtip, vveri)
                karmasik = False
            else:
                anahtar_i = struct.unpack_from("<I", v, e + 4)[0]
                if bayr & GIRDI_KARMASIK:
                    deger = None
                    karmasik = True
                else:
                    _vb, _r, vtip, vveri = struct.unpack_from("<HBBI", v, e + 8)
                    deger = self._deger(vtip, vveri)
                    karmasik = False
            anahtar = anahtar_dizeleri[anahtar_i] if anahtar_dizeleri is not None else str(anahtar_i)
            k = Kaynak(kimlik, tip_adi, anahtar, dil_s, ulke_s, deger, karmasik)
            self.girdiler.setdefault(kimlik, []).append(k)
            self.anahtar_indeksi.setdefault("%s/%s" % (tip_adi, anahtar), kimlik)

    def _deger(self, vtip, vveri):
        if vtip == TYPE_STRING and self.genel_dizeler is not None:
            return self.genel_dizeler[vveri]
        return deger_coz(vtip, vveri)

    # --- Sorgu -----------------------------------------------------------
    def coz(self, kimlik, dil: str = "", derinlik: int = 0):
        """Kimliği değere çevirir. dil verilirse o dildeki değer tercih edilir."""
        if isinstance(kimlik, Referans):
            kimlik = kimlik.kimlik
        if isinstance(kimlik, str):
            kimlik = self.anahtar_indeksi.get(kimlik.lstrip("@"))
            if kimlik is None:
                return None
        adaylar = self.girdiler.get(kimlik)
        if not adaylar:
            return None
        secilen = None
        if dil:
            secilen = next((k for k in adaylar if k.dil == dil), None)
        if secilen is None:
            secilen = next((k for k in adaylar if not k.dil and not k.ulke), None)
        if secilen is None:
            secilen = adaylar[0]
        d = secilen.deger
        if isinstance(d, Referans) and derinlik < 8:
            return self.coz(d.kimlik, dil, derinlik + 1)
        return d

    def ad(self, kimlik) -> str:
        """Kimliğin 'tip/anahtar' adını döndürür."""
        if isinstance(kimlik, Referans):
            kimlik = kimlik.kimlik
        adaylar = self.girdiler.get(kimlik)
        if not adaylar:
            return ""
        return "%s/%s" % (adaylar[0].tip, adaylar[0].anahtar)

    def dizeler(self):
        """Tüm 'string' tipindeki (anahtar, varsayılan değer) çiftleri."""
        for kimlik, adaylar in self.girdiler.items():
            k = adaylar[0]
            if k.tip != "string":
                continue
            d = self.coz(kimlik)
            if isinstance(d, str) and not isinstance(d, Referans):
                yield k.anahtar, d

    def diller(self):
        return sorted({k.dil + ("-" + k.ulke if k.ulke else "")
                       for a in self.girdiler.values() for k in a if k.dil})


def _dil_coz(iki: bytes) -> str:
    """ResTable_config dil/ülke alanı: ASCII ya da 3 harfli paketlenmiş biçim."""
    if iki == b"\x00\x00" or len(iki) < 2:
        return ""
    if iki[0] & 0x80:
        # 3 harfli paketlenmiş kod
        a = iki[1] & 0x1F
        b = ((iki[1] & 0xE0) >> 5) | ((iki[0] & 0x03) << 3)
        c = (iki[0] & 0x7C) >> 2
        return "".join(chr(x + ord("a")) for x in (a, b, c))
    return iki.decode("ascii", errors="replace")
