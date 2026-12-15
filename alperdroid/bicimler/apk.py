# -*- coding: utf-8 -*-
"""APK dosyasını açıp tüm parçalarını (manifest, kaynaklar, DEX, imza) bir araya getirir."""
from __future__ import annotations

import hashlib
import os
import struct
import zipfile
import zlib

from .axml import AXML, AXMLHatasi, Referans
from .arsc import KaynakTablosu
from .dex import DEX, DEXHatasi, tanimlayici_to_sinif
from .imza import imzalari_coz
from .manifest import Manifest

METIN_UZANTILARI = (".json", ".xml", ".js", ".html", ".htm", ".txt", ".properties",
                    ".cfg", ".conf", ".ini", ".yml", ".yaml", ".plist", ".config")
AZAMI_METIN_DOSYASI = 512 * 1024
AZAMI_GOMULU_DEX = 64 * 1024 * 1024


class APKHatasi(Exception):
    pass


def ozetler(yol: str):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(yol, "rb") as f:
        for parca in iter(lambda: f.read(1 << 20), b""):
            md5.update(parca)
            sha1.update(parca)
            sha256.update(parca)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


class APK:
    """Bir APK'nın ayrıştırılmış hali.

    >>> a = APK("uygulama.apk")
    >>> a.manifest.paket, a.uygulama_adi, len(a.dizeler)
    """

    def __init__(self, yol: str, dex_oku: bool = True):
        if not os.path.isfile(yol):
            raise APKHatasi("Dosya bulunamadı: %s" % yol)
        self.yol = yol
        self.boyut = os.path.getsize(yol)
        self.uyarilar = []
        self.zip_hileleri = []
        try:
            self.zf = zipfile.ZipFile(yol)
        except zipfile.BadZipFile as h:
            raise APKHatasi("Geçerli bir ZIP/APK değil: %s" % h)
        self.ozet = ozetler(yol)
        self.dosyalar = self.zf.namelist()
        self._dosya_bilgi = {}
        for i in self.zf.infolist():
            if i.filename in self._dosya_bilgi:
                self.zip_hileleri.append("Yinelenen ZIP girdisi: %s" % i.filename)
            self._dosya_bilgi[i.filename] = i
            if i.flag_bits & 0x1:
                self.zip_hileleri.append("Sahte şifreleme bayrağı: %s" % i.filename)
            if i.compress_type not in (0, 8):
                self.zip_hileleri.append("Desteklenmeyen sıkıştırma yöntemi (%d): %s"
                                         % (i.compress_type, i.filename))

        # --- Kaynak tablosu ---
        self.kaynaklar = None
        if "resources.arsc" in self._dosya_bilgi:
            try:
                self.kaynaklar = KaynakTablosu(self.oku("resources.arsc"))
            except Exception as h:  # bozuk arsc analizi durdurmasın
                self.uyarilar.append("resources.arsc çözülemedi: %s" % h)

        # --- Manifest ---
        if "AndroidManifest.xml" not in self._dosya_bilgi:
            raise APKHatasi("AndroidManifest.xml yok; bu bir APK değil (AAB/XAPK olabilir)")
        try:
            self.axml = AXML(self.oku("AndroidManifest.xml"))
        except (AXMLHatasi, struct.error) as h:
            raise APKHatasi("Manifest çözülemedi: %s" % h)
        self.uyarilar.extend("Manifest: " + u for u in self.axml.uyarilar)
        self.manifest = Manifest(self.axml.kok, self.kaynaklar)

        # --- Uygulama adı ---
        self.uygulama_adi = ""
        self.uygulama_adi_tr = ""
        etiket = self.manifest.etiket_ham
        if isinstance(etiket, Referans) and self.kaynaklar is not None:
            self.uygulama_adi = str(self.kaynaklar.coz(etiket) or "")
            self.uygulama_adi_tr = str(self.kaynaklar.coz(etiket, dil="tr") or "")
        elif etiket is not None:
            self.uygulama_adi = str(etiket)
        if not self.uygulama_adi:
            self.uygulama_adi = self.manifest.paket

        # --- İmza ---
        self.imza = imzalari_coz(yol, self.zf)

        # --- DEX ---
        self.dexler = []
        self.gomulu_kod = []  # assets/ vb. içinde gizlenmiş dex/apk/jar
        if dex_oku:
            self._dex_yukle()

    # ------------------------------------------------------------------
    def oku(self, ad: str) -> bytes:
        """ZIP girdisini okur; zararlıların kullandığı ZIP hilelerine dayanıklıdır."""
        bilgi = self._dosya_bilgi.get(ad)
        if bilgi is None:
            raise KeyError(ad)
        try:
            if not (bilgi.flag_bits & 0x1) and bilgi.compress_type in (0, 8):
                return self.zf.read(bilgi)
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, OSError):
            pass
        return self._ham_oku(bilgi)

    def _ham_oku(self, bilgi) -> bytes:
        """Yerel dosya başlığından doğrudan okuma (Android'in davranışını taklit eder)."""
        with open(self.yol, "rb") as f:
            f.seek(bilgi.header_offset)
            yb = f.read(30)
            if yb[:4] != b"PK\x03\x04":
                raise APKHatasi("Yerel başlık bozuk: %s" % bilgi.filename)
            ad_boy, ek_boy = struct.unpack_from("<HH", yb, 26)
            f.seek(bilgi.header_offset + 30 + ad_boy + ek_boy)
            ham = f.read(bilgi.compress_size)
        if bilgi.compress_type == 0 or bilgi.compress_size == bilgi.file_size:
            # Android, sıkıştırma yöntemi alanını yok sayıp boyutlar eşitse "stored" kabul eder.
            try:
                return zlib.decompressobj(-15).decompress(ham) if bilgi.compress_size != bilgi.file_size else ham
            except zlib.error:
                return ham
        try:
            return zlib.decompressobj(-15).decompress(ham)
        except zlib.error:
            return ham

    def _dex_yukle(self):
        kok_dexler = sorted((d for d in self.dosyalar if "/" not in d and d.endswith(".dex")),
                            key=lambda d: (len(d), d))
        for ad in kok_dexler:
            try:
                self.dexler.append(DEX(self.oku(ad), ad))
            except (DEXHatasi, struct.error, KeyError, APKHatasi) as h:
                self.uyarilar.append("%s okunamadı: %s" % (ad, h))
        for ad in self.dosyalar:
            if ad in kok_dexler or ad.endswith("/"):
                continue
            alt = ad.lower()
            bilgi = self._dosya_bilgi[ad]
            if bilgi.file_size < 0x70 or bilgi.file_size > AZAMI_GOMULU_DEX:
                continue
            if alt.startswith(("assets/", "res/raw/")) or alt.endswith((".dex", ".jar", ".apk", ".odex")):
                try:
                    with self.zf.open(bilgi) as f:
                        bas = f.read(8)
                except Exception:
                    continue
                if bas[:4] == b"dex\n":
                    self.gomulu_kod.append({"dosya": ad, "tur": "dex", "boyut": bilgi.file_size})
                    try:
                        self.dexler.append(DEX(self.oku(ad), ad))
                    except (DEXHatasi, struct.error) as h:
                        self.uyarilar.append("Gömülü DEX %s okunamadı: %s" % (ad, h))
                elif bas[:4] == b"PK\x03\x04" and alt.startswith(("assets/", "res/raw/")):
                    self.gomulu_kod.append({"dosya": ad, "tur": "zip/apk/jar", "boyut": bilgi.file_size})

    # ------------------------------------------------------------------
    @property
    def dizeler(self):
        """DEX dizeleri (tekil)."""
        if not hasattr(self, "_dizeler"):
            s = set()
            for d in self.dexler:
                s.update(d.dizeler)
            self._dizeler = s
        return self._dizeler

    @property
    def siniflar(self):
        """APK'da tanımlı tüm sınıflar, noktalı biçim, sıralı."""
        if not hasattr(self, "_siniflar"):
            s = set()
            for d in self.dexler:
                for t in d.tanimli_siniflar:
                    c = tanimlayici_to_sinif(t)
                    if c:
                        s.add(c)
            self._siniflar = sorted(s)
        return self._siniflar

    @property
    def tipler(self):
        """Tanımlı + referans verilen tüm tipler (tanımlayıcı biçim)."""
        if not hasattr(self, "_tipler"):
            s = set()
            for d in self.dexler:
                s.update(d.tipler)
            self._tipler = s
        return self._tipler

    @property
    def metotlar(self):
        if not hasattr(self, "_metotlar"):
            s = set()
            for d in self.dexler:
                s.update(d.metotlar)
            self._metotlar = s
        return self._metotlar

    def kaynak_dizeleri(self):
        """resources.arsc içindeki string kaynakları (anahtar, değer)."""
        if self.kaynaklar is None:
            return []
        try:
            return list(self.kaynaklar.dizeler())
        except Exception:
            return []

    def metin_dosyalari(self, azami_dosya: int = 400):
        """assets/ ve res/raw/ altındaki küçük metin dosyaları: [(ad, metin)]."""
        sonuc = []
        for ad in self.dosyalar:
            alt = ad.lower()
            if not alt.startswith(("assets/", "res/raw/")) or not alt.endswith(METIN_UZANTILARI):
                continue
            bilgi = self._dosya_bilgi[ad]
            if bilgi.file_size > AZAMI_METIN_DOSYASI:
                continue
            try:
                sonuc.append((ad, self.oku(ad).decode("utf-8", "ignore")))
            except Exception:
                continue
            if len(sonuc) >= azami_dosya:
                break
        return sonuc

    def xml_kaynak(self, referans):
        """res/xml/... gibi derlenmiş XML kaynağını çözüp kök Oge döndürür."""
        yol = None
        if isinstance(referans, Referans) and self.kaynaklar is not None:
            yol = self.kaynaklar.coz(referans)
        elif isinstance(referans, str) and referans.startswith("res/"):
            yol = referans
        if not yol or yol not in self._dosya_bilgi:
            return None
        try:
            return AXML(self.oku(yol)).kok
        except Exception:
            return None

    @property
    def yerel_mimariler(self):
        return sorted({d.split("/")[1] for d in self.dosyalar
                       if d.startswith("lib/") and d.count("/") >= 2})

    @property
    def yerel_kutuphaneler(self):
        return sorted({d.rsplit("/", 1)[-1] for d in self.dosyalar
                       if d.startswith("lib/") and d.endswith(".so")})

    def dosya_boyu(self, ad):
        b = self._dosya_bilgi.get(ad)
        return b.file_size if b else 0

    def kapat(self):
        try:
            self.zf.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.kapat()
