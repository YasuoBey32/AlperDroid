# -*- coding: utf-8 -*-
"""Çözülmüş AndroidManifest.xml ağacından anlamlı uygulama modeli üretir."""
from __future__ import annotations

from .axml import Oge, Referans

BILESEN_ETIKETLERI = ("activity", "activity-alias", "service", "receiver", "provider")
BILESEN_TR = {"activity": "Etkinlik (activity)", "activity-alias": "Etkinlik takma adı",
              "service": "Servis", "receiver": "Yayın alıcısı (receiver)",
              "provider": "İçerik sağlayıcı (provider)"}


def _bool(d, varsayilan=None):
    if d is None:
        return varsayilan
    if isinstance(d, bool):
        return d
    if isinstance(d, int):
        return d != 0
    s = str(d).strip().lower()
    if s in ("true", "1"):
        return True
    if s in ("false", "0"):
        return False
    return varsayilan  # referans vb.: belirsiz


def _int(d, varsayilan=None):
    if d is None:
        return varsayilan
    if isinstance(d, bool):
        return int(d)
    if isinstance(d, int):
        return d
    try:
        return int(str(d), 0)
    except ValueError:
        return varsayilan


class NiyetFiltresi:
    """<intent-filter> özeti."""

    def __init__(self, oge: Oge):
        self.eylemler = [str(a.al("name", "")) for a in oge.bul("action")]
        self.kategoriler = [str(c.al("name", "")) for c in oge.bul("category")]
        self.semalar, self.konaklar, self.yollar, self.mime = [], [], [], []
        for d in oge.bul("data"):
            for anahtar, liste in (("scheme", self.semalar), ("host", self.konaklar),
                                   ("mimeType", self.mime)):
                v = d.al(anahtar)
                if v is not None:
                    liste.append(str(v))
            for anahtar in ("path", "pathPrefix", "pathPattern"):
                v = d.al(anahtar)
                if v is not None:
                    self.yollar.append(str(v))
        self.oncelik = _int(oge.al("priority"), 0)
        self.otomatik_dogrula = _bool(oge.al("autoVerify"), False)

    def sozluk(self):
        d = {"eylemler": self.eylemler, "kategoriler": self.kategoriler}
        if self.semalar:
            d["semalar"] = self.semalar
        if self.konaklar:
            d["konaklar"] = self.konaklar
        if self.yollar:
            d["yollar"] = self.yollar
        if self.mime:
            d["mime"] = self.mime
        if self.oncelik:
            d["oncelik"] = self.oncelik
        return d


class Bilesen:
    def __init__(self, tur: str, oge: Oge, paket: str, hedef_sdk: int):
        self.tur = tur
        self.ad = tam_sinif_adi(str(oge.al("name", "") or ""), paket)
        self.hedef = tam_sinif_adi(str(oge.al("targetActivity", "") or ""), paket) if tur == "activity-alias" else ""
        self.filtreler = [NiyetFiltresi(f) for f in oge.bul("intent-filter")]
        acik = _bool(oge.al("exported"))
        self.exported_belirtilmis = acik is not None
        if acik is None:
            # Android 12 (API 31) öncesi: filtre varsa varsayılan olarak dışa açık.
            # Provider için API 17 öncesi varsayılan true.
            if tur == "provider":
                acik = hedef_sdk is not None and hedef_sdk < 17
            else:
                acik = bool(self.filtreler)
        self.disa_acik = acik
        self.izin = str(oge.al("permission") or "")
        self.okuma_izni = str(oge.al("readPermission") or "")
        self.yazma_izni = str(oge.al("writePermission") or "")
        self.etkin = _bool(oge.al("enabled"), True)
        self.surec = str(oge.al("process") or "")
        self.yetkiler = str(oge.al("authorities") or "")
        self.uri_izni = _bool(oge.al("grantUriPermissions"), False)
        self.on_plan_turu = oge.al("foregroundServiceType")
        self.meta = {str(m.al("name", "")): m.al("value", m.al("resource")) for m in oge.bul("meta-data")}
        self.son_gorevlerden_gizli = _bool(oge.al("excludeFromRecents"), False)

    @property
    def eylemler(self):
        return [e for f in self.filtreler for e in f.eylemler]

    @property
    def kategoriler(self):
        return [c for f in self.filtreler for c in f.kategoriler]

    @property
    def baslatici(self):
        return any("android.intent.action.MAIN" in f.eylemler and
                   "android.intent.category.LAUNCHER" in f.kategoriler for f in self.filtreler)

    @property
    def korumasiz(self):
        """Dışa açık ve hiçbir izinle korunmuyor mu?"""
        if not self.disa_acik:
            return False
        if self.tur == "provider":
            return not (self.izin or (self.okuma_izni and self.yazma_izni))
        return not self.izin

    def sozluk(self):
        d = {"tur": self.tur, "ad": self.ad, "disa_acik": self.disa_acik,
             "izin": self.izin or None, "etkin": self.etkin}
        if self.hedef:
            d["hedef"] = self.hedef
        if self.filtreler:
            d["niyet_filtreleri"] = [f.sozluk() for f in self.filtreler]
        if self.yetkiler:
            d["yetkiler"] = self.yetkiler
        if self.surec:
            d["surec"] = self.surec
        if self.meta:
            d["meta"] = {k: str(v) for k, v in self.meta.items()}
        return d


def tam_sinif_adi(ad: str, paket: str) -> str:
    if not ad:
        return ad
    if ad.startswith("."):
        return paket + ad
    if "." not in ad:
        return paket + "." + ad
    return ad


class Manifest:
    """AndroidManifest.xml'den çıkarılan uygulama modeli."""

    def __init__(self, kok: Oge, kaynaklar=None):
        self.kok = kok
        self.kaynaklar = kaynaklar
        self.paket = str(kok.al("package", "") or kok.oznitelikler.get("package", "") or "")
        self.surum_kodu = _int(kok.al("versionCode"))
        self.surum_adi = self._metin(kok.al("versionName"))
        self.paylasilan_kullanici = str(kok.al("sharedUserId") or "")
        self.kurulum_yeri = kok.al("installLocation")
        derleme = kok.al("compileSdkVersion") or kok.oznitelikler.get("platformBuildVersionCode")
        self.derleme_sdk = _int(derleme)
        sdk = (kok.bul("uses-sdk") or [Oge("uses-sdk")])[0]
        self.min_sdk = _int(self._metin(sdk.al("minSdkVersion")), 1)
        self.hedef_sdk = _int(self._metin(sdk.al("targetSdkVersion")), self.min_sdk)
        self.azami_sdk = _int(self._metin(sdk.al("maxSdkVersion")))

        self.izinler = []
        self.izin_azami_sdk = {}
        for etiket in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            for o in kok.bul(etiket):
                ad = str(o.al("name", "") or "")
                if ad and ad not in self.izinler:
                    azami = _int(o.al("maxSdkVersion"))
                    # maxSdkVersion, desteklenen en düşük sürümün altındaysa izin hiçbir
                    # cihazda istenmez; listeye alma.
                    if azami is not None and self.min_sdk and azami < self.min_sdk:
                        continue
                    if azami is not None:
                        self.izin_azami_sdk[ad] = azami
                    self.izinler.append(ad)
        self.tanimli_izinler = [{"ad": str(o.al("name", "")),
                                 "koruma": _koruma(o.al("protectionLevel"))}
                                for o in kok.bul("permission")]
        self.ozellikler = [str(o.al("name", "")) for o in kok.bul("uses-feature") if o.al("name")]
        self.sorgular = []
        for q in kok.bul("queries"):
            for p in q.bul("package"):
                self.sorgular.append(str(p.al("name", "")))
            for niyet in q.bul("intent"):
                for a in niyet.bul("action"):
                    self.sorgular.append("niyet:" + str(a.al("name", "")))

        uyg = (kok.bul("application") or [Oge("application")])[0]
        self.uygulama = uyg
        self.uygulama_sinifi = tam_sinif_adi(str(uyg.al("name") or ""), self.paket)
        self.etiket_ham = uyg.al("label")
        self.hata_ayiklanabilir = _bool(uyg.al("debuggable"), False)
        self.yedek_izni = _bool(uyg.al("allowBackup"), True)
        self.yedek_izni_belirtilmis = uyg.al("allowBackup") is not None
        acik_trafik = _bool(uyg.al("usesCleartextTraffic"))
        self.acik_trafik_belirtilmis = acik_trafik is not None
        if acik_trafik is None:
            acik_trafik = (self.hedef_sdk or 1) < 28
        self.acik_trafik = acik_trafik
        self.ag_guvenlik_yapilandirmasi = uyg.al("networkSecurityConfig")
        self.test_amacli = _bool(uyg.al("testOnly"), False)
        self.yerel_kutuphane_cikar = _bool(uyg.al("extractNativeLibs"), True)
        self.eski_depolama = _bool(uyg.al("requestLegacyExternalStorage"), False)
        self.uygulama_meta = {str(m.al("name", "")): m.al("value", m.al("resource"))
                              for m in uyg.bul("meta-data")}
        self.bilesenler = []
        for etiket in BILESEN_ETIKETLERI:
            for o in uyg.bul(etiket):
                self.bilesenler.append(Bilesen(etiket, o, self.paket, self.hedef_sdk))

    def _metin(self, d):
        """Kaynak referansıysa çöz, değilse olduğu gibi döndür."""
        if isinstance(d, Referans) and self.kaynaklar is not None:
            c = self.kaynaklar.coz(d)
            return c if c is not None else str(d)
        return d

    def tur(self, t):
        return [b for b in self.bilesenler if b.tur == t]

    @property
    def baslatici_var(self):
        return any(b.baslatici and b.etkin for b in self.bilesenler
                   if b.tur in ("activity", "activity-alias"))

    @property
    def disa_acik_bilesenler(self):
        return [b for b in self.bilesenler if b.disa_acik and b.etkin
                and not (b.tur in ("activity", "activity-alias") and b.baslatici)]

    def niyet_dinleyenler(self, eylem):
        return [b for b in self.bilesenler if eylem in b.eylemler]

    def izin_korumali(self, izin):
        return [b for b in self.bilesenler if b.izin == izin]

    def sozluk(self):
        return {
            "paket": self.paket, "surum_kodu": self.surum_kodu, "surum_adi": str(self.surum_adi or ""),
            "min_sdk": self.min_sdk, "hedef_sdk": self.hedef_sdk, "derleme_sdk": self.derleme_sdk,
            "paylasilan_kullanici": self.paylasilan_kullanici or None,
            "uygulama_sinifi": self.uygulama_sinifi or None,
            "hata_ayiklanabilir": self.hata_ayiklanabilir, "yedek_izni": self.yedek_izni,
            "acik_trafik": self.acik_trafik,
            "ag_guvenlik_yapilandirmasi": str(self.ag_guvenlik_yapilandirmasi) if self.ag_guvenlik_yapilandirmasi else None,
            "test_amacli": self.test_amacli,
            "izinler": self.izinler, "tanimli_izinler": self.tanimli_izinler,
            "ozellikler": self.ozellikler, "sorgular": self.sorgular,
            "bilesenler": [b.sozluk() for b in self.bilesenler],
        }


KORUMA_SEVIYELERI = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}


def _koruma(d):
    if d is None:
        return "normal"
    if isinstance(d, str) and not d.startswith("0x"):
        return d
    n = _int(d, 0)
    taban = KORUMA_SEVIYELERI.get(n & 0xF, str(n & 0xF))
    return taban
