# -*- coding: utf-8 -*-
"""Dalvik Executable (DEX) çözücüsü.

Uygulamanın derlenmiş kodu classes.dex, classes2.dex ... dosyalarındadır.
Kodun tamamını çözmeye (decompile) gerek yok: güvenlik analizi için şu tablolar
çok değerli bilgi taşır ve hızla okunur:

  * string_ids  -> koddaki tüm sabit dizeler (URL, IP, anahtar, komut...)
  * type_ids    -> kullanılan/tanımlanan tüm tipler (sınıf adları)
  * class_defs  -> APK'nın KENDİ tanımladığı sınıflar (izleyici tespiti için)
  * method_ids  -> çağrılan/tanımlanan tüm metotlar (ör. SmsManager.sendTextMessage)

Başlık düzeni (https://source.android.com/docs/core/runtime/dex-format):

    0x00 magic "dex\\n0NN\\0"   0x38 string_ids_size  0x3C string_ids_off
    0x40 type_ids_size          0x44 type_ids_off
    0x58 method_ids_size        0x5C method_ids_off
    0x60 class_defs_size        0x64 class_defs_off
"""
from __future__ import annotations

import struct
import zlib

DEX_SURUMLERI = (b"035", b"036", b"037", b"038", b"039", b"040", b"041")


class DEXHatasi(Exception):
    pass


def uleb128(veri: bytes, p: int):
    """(değer, yeni_konum) döndürür."""
    sonuc = 0
    kaydir = 0
    while True:
        b = veri[p]
        p += 1
        sonuc |= (b & 0x7F) << kaydir
        if b < 0x80 or kaydir > 28:
            return sonuc, p
        kaydir += 7


def mutf8_coz(ham: bytes) -> str:
    """Modified UTF-8 (Java/DEX) çözücü.

    Standart UTF-8'den farkları: NUL karakteri C0 80 olarak, BMP dışı karakterler
    ise iki ayrı 3 baytlık vekil (surrogate) olarak kodlanır (CESU-8).
    """
    try:
        return ham.decode("utf-8")
    except UnicodeDecodeError:
        pass
    birimler = []
    i = 0
    n = len(ham)
    while i < n:
        b = ham[i]
        if b < 0x80:
            birimler.append(b)
            i += 1
        elif (b & 0xE0) == 0xC0 and i + 1 < n:
            birimler.append(((b & 0x1F) << 6) | (ham[i + 1] & 0x3F))
            i += 2
        elif (b & 0xF0) == 0xE0 and i + 2 < n:
            birimler.append(((b & 0x0F) << 12) | ((ham[i + 1] & 0x3F) << 6) | (ham[i + 2] & 0x3F))
            i += 3
        else:
            birimler.append(0xFFFD)
            i += 1
    paket = struct.pack("<%dH" % len(birimler), *birimler)
    return paket.decode("utf-16-le", errors="replace")


def tanimlayici_to_sinif(t: str) -> str:
    """'Lcom/ornek/Sinif;' -> 'com.ornek.Sinif'. Dizi ve ilkel tipler için ''."""
    if len(t) > 2 and t[0] == "L" and t[-1] == ";":
        return t[1:-1].replace("/", ".")
    return ""


class DEX:
    """Tek bir DEX dosyasının dize/tip/sınıf/metot tabloları."""

    def __init__(self, veri: bytes, ad: str = "classes.dex", azami_dize: int = 2_000_000):
        self.ad = ad
        self.uyarilar = []
        if len(veri) < 0x70:
            raise DEXHatasi("%s: DEX başlığı için çok kısa" % ad)
        if veri[:4] != b"dex\n" or veri[7:8] != b"\x00":
            raise DEXHatasi("%s: DEX imzası (magic) yok" % ad)
        self.surum = veri[4:7].decode("ascii", "replace")
        if veri[4:7] not in DEX_SURUMLERI:
            self.uyarilar.append("Bilinmeyen DEX sürümü %s" % self.surum)
        (self.saglama, ) = struct.unpack_from("<I", veri, 8)
        self.sha1_imza = veri[12:32].hex()
        (self.dosya_boyu, self.baslik_boyu, endian) = struct.unpack_from("<III", veri, 32)
        if endian != 0x12345678:
            self.uyarilar.append("Ters bayt sıralı (big-endian) DEX desteklenmiyor")
        (s_say, s_ofs, t_say, t_ofs, p_say, p_ofs, f_say, f_ofs,
         m_say, m_ofs, c_say, c_ofs, d_say, d_ofs) = struct.unpack_from("<14I", veri, 0x38)
        self.sayilar = {"dize": s_say, "tip": t_say, "prototip": p_say, "alan": f_say,
                        "metot": m_say, "sinif": c_say}
        self.saglama_gecerli = (zlib.adler32(veri[12:]) & 0xFFFFFFFF) == self.saglama
        if not self.saglama_gecerli:
            self.uyarilar.append("Adler32 sağlama toplamı tutmuyor (değiştirilmiş/elle üretilmiş DEX)")
        n = len(veri)
        if s_say > azami_dize or s_ofs + s_say * 4 > n:
            self.uyarilar.append("string_ids tablosu dosya sınırını aşıyor; kırpıldı")
            s_say = max(0, min(s_say, (n - s_ofs) // 4, azami_dize))
        ofsetler = struct.unpack_from("<%dI" % s_say, veri, s_ofs) if s_say else ()
        dizeler = []
        ekle = dizeler.append
        for o in ofsetler:
            try:
                _uzunluk, p = uleb128(veri, o)
                son = veri.index(b"\x00", p)
                ekle(mutf8_coz(veri[p:son]))
            except (IndexError, ValueError):
                ekle("")
        self.dizeler = dizeler

        if t_ofs + t_say * 4 > n:
            t_say = max(0, (n - t_ofs) // 4)
        tip_idx = struct.unpack_from("<%dI" % t_say, veri, t_ofs) if t_say else ()
        self.tipler = [dizeler[i] if i < len(dizeler) else "" for i in tip_idx]

        if m_ofs + m_say * 8 > n:
            m_say = max(0, (n - m_ofs) // 8)
        self._metot_ham = (veri, m_ofs, m_say)

        if c_ofs + c_say * 32 > n:
            c_say = max(0, (n - c_ofs) // 32)
        siniflar = []
        for i in range(c_say):
            sinif_idx = struct.unpack_from("<I", veri, c_ofs + i * 32)[0]
            if sinif_idx < len(self.tipler):
                siniflar.append(self.tipler[sinif_idx])
        self.tanimli_siniflar = siniflar
        self._metotlar = None

    @property
    def metotlar(self):
        """'Lpaket/Sinif;->metotAdi' biçiminde metot referansları (tembel okunur)."""
        if self._metotlar is None:
            veri, ofs, say = self._metot_ham
            sonuc = []
            tipler = self.tipler
            dizeler = self.dizeler
            for i in range(say):
                sinif_i, _proto, ad_i = struct.unpack_from("<HHI", veri, ofs + i * 8)
                if sinif_i < len(tipler) and ad_i < len(dizeler):
                    sonuc.append(tipler[sinif_i] + "->" + dizeler[ad_i])
            self._metotlar = sonuc
        return self._metotlar

    def sinif_adlari(self):
        """Noktalı biçimde tanımlı sınıf adları."""
        return [tanimlayici_to_sinif(t) for t in self.tanimli_siniflar if t]

    def __repr__(self):
        return "<DEX %s v%s: %d dize, %d sınıf>" % (self.ad, self.surum, len(self.dizeler),
                                                   len(self.tanimli_siniflar))
