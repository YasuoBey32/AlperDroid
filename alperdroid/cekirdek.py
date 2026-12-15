# -*- coding: utf-8 -*-
"""Ortak veri yapıları: Bulgu, AnalizSonucu ve puanlama."""
from __future__ import annotations

import datetime as _dt
import math

SEVIYELER = ["KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK", "BİLGİ"]

# Ham risk ağırlıkları (seviye başına). Puan = 100 · e^(-toplam/OLCEK): ilk bulgular puanı
# hızla düşürür, sonrakiler azalan etkiyle; böylece onlarca küçük bulgu tek başına puanı
# sıfırlamaz ama birkaç kritik bulgu her zaman dibe çeker.
DUSUS = {"KRİTİK": 35, "YÜKSEK": 12, "ORTA": 5, "DÜŞÜK": 1.5, "BİLGİ": 0}
OLCEK = 120.0
KATEGORI_TAVANI = 40  # tek bir kategoriden gelebilecek azami ham risk

HARF_NOTLARI = [
    (90, "AA", "Örnek davranış. Gizliliğine ve güvenliğine saygılı."),
    (85, "BA", "Çok iyi. Küçük pürüzler var."),
    (80, "BB", "İyi. Birkaç noktaya dikkat."),
    (75, "CB", "Orta üstü. Bazı izinler/izleyiciler gözden geçirilmeli."),
    (65, "CC", "Orta. Belirgin riskler var."),
    (55, "DC", "Zayıf. Ciddi gizlilik/güvenlik sorunları."),
    (45, "DD", "Kötü. Kullanmadan önce iki kez düşün."),
    (0, "FF", "Kaldı. Bu uygulama verine/cihazına tehdit oluşturuyor."),
]

KARAR_GUVENLI = "GÜVENLİ"
KARAR_DIKKAT = "DİKKAT"
KARAR_TEHLIKELI = "TEHLİKELİ"


class Bulgu:
    """Tek bir analiz bulgusu.

    etki: "gizlilik" | "guvenlik" | "ikisi" | "yok" -> hangi puanı düşürdüğü
    """

    __slots__ = ("seviye", "baslik", "aciklama", "oneri", "kategori", "kanit", "etki", "kimlik")

    def __init__(self, seviye, baslik, aciklama="", oneri="", kategori="genel", kanit=None,
                 etki="guvenlik", kimlik=""):
        if seviye not in SEVIYELER:
            raise ValueError("Geçersiz seviye: %s" % seviye)
        self.seviye = seviye
        self.baslik = baslik
        self.aciklama = aciklama
        self.oneri = oneri
        self.kategori = kategori
        if kanit is None:
            kanit = []
        elif isinstance(kanit, str):
            kanit = [kanit]
        self.kanit = list(kanit)
        self.etki = etki
        self.kimlik = kimlik or kategori

    def sozluk(self):
        return {"seviye": self.seviye, "baslik": self.baslik, "aciklama": self.aciklama,
                "oneri": self.oneri, "kategori": self.kategori, "kanit": self.kanit[:25],
                "etki": self.etki, "kimlik": self.kimlik}

    def __repr__(self):
        return "<Bulgu %s %s>" % (self.seviye, self.baslik)


def harf_notu(puan: int):
    for esik, harf, yorum in HARF_NOTLARI:
        if puan >= esik:
            return harf, yorum
    return "FF", HARF_NOTLARI[-1][2]


class AnalizSonucu:
    """Bir APK'nın analiz çıktısı. Rapor üreticileri bu nesneyi kullanır."""

    def __init__(self, dosya: str):
        self.dosya = dosya
        self.tarih = _dt.datetime.now().replace(microsecond=0).isoformat()
        self.bilgi = {}          # uygulama özeti
        self.bulgular = []       # [Bulgu]
        self.izinler = []        # [izin bilgisi sözlüğü]
        self.izleyiciler = []    # [{"ad","kategoriler","eslesen","web"}]
        self.sirlar = []         # [{"tur","deger_maskeli","seviye","kaynak"}]
        self.ag = {"url": [], "acik_url": [], "ip": [], "eposta": [], "alan_adlari": []}
        self.sertifika = {}
        self.bilesenler = {}
        self.puan = {}
        self.karar = ""
        self.karar_nedeni = ""
        self.sure = 0.0
        self.uyarilar = []

    def ekle(self, *args, **kw):
        b = args[0] if args and isinstance(args[0], Bulgu) else Bulgu(*args, **kw)
        self.bulgular.append(b)
        return b

    def sayim(self):
        s = {k: 0 for k in SEVIYELER}
        for b in self.bulgular:
            s[b.seviye] += 1
        return s

    def sirali_bulgular(self):
        return sorted(self.bulgular, key=lambda b: (SEVIYELER.index(b.seviye), b.kategori))

    # ------------------------------------------------------------------
    def puanla(self):
        """Gizlilik ve Güvenlik puanlarını, harf notlarını ve kararı hesaplar.

        Her bulgu kendi etki alanına (gizlilik/güvenlik) seviyesine göre ham risk ekler.
        Aynı kategoriden gelen ham risk KATEGORI_TAVANI ile sınırlanır (ör. 30 izleyici
        tek başına puanı sıfırlamasın). KRİTİK bulgular tavana takılmaz.
        """
        dusus = {"gizlilik": {}, "guvenlik": {}}
        for b in self.bulgular:
            alanlar = ("gizlilik", "guvenlik") if b.etki == "ikisi" else (b.etki,)
            for a in alanlar:
                if a not in dusus:
                    continue
                anahtar = b.kategori if b.seviye != "KRİTİK" else "#kritik:" + b.kimlik
                dusus[a][anahtar] = dusus[a].get(anahtar, 0) + DUSUS[b.seviye]
        puanlar = {}
        for a, kat in dusus.items():
            toplam = sum(v if k.startswith("#kritik:") else min(v, KATEGORI_TAVANI) for k, v in kat.items())
            p = int(round(100 * math.exp(-toplam / OLCEK)))
            harf, yorum = harf_notu(p)
            puanlar[a] = {"puan": p, "harf": harf, "yorum": yorum}
        self.puan = puanlar
        say = self.sayim()
        zararli_kritik = any(b.seviye == "KRİTİK" and b.kategori in
                             ("zararli", "stalkerware", "bankaci", "c2") for b in self.bulgular)
        g, s = puanlar["gizlilik"]["puan"], puanlar["guvenlik"]["puan"]
        if zararli_kritik or s < 40 or say["KRİTİK"] >= 2:
            self.karar = KARAR_TEHLIKELI
            neden = [b.baslik for b in self.bulgular if b.seviye == "KRİTİK"][:3]
            self.karar_nedeni = ("Kritik bulgular: " + "; ".join(neden)) if neden else \
                "Güvenlik puanı çok düşük (%d/100)." % s
        elif say["KRİTİK"] or say["YÜKSEK"] or g < 65 or s < 70:
            self.karar = KARAR_DIKKAT
            neden = [b.baslik for b in self.bulgular if b.seviye in ("KRİTİK", "YÜKSEK")][:3]
            self.karar_nedeni = ("; ".join(neden)) if neden else \
                "Gizlilik %d/100, güvenlik %d/100." % (g, s)
        else:
            self.karar = KARAR_GUVENLI
            self.karar_nedeni = "Ciddi bir zararlı/casus göstergesi bulunmadı."
        return puanlar

    def sozluk(self):
        return {
            "arac": "AlperDroid", "dosya": self.dosya, "tarih": self.tarih, "sure_sn": round(self.sure, 2),
            "uygulama": self.bilgi, "karar": self.karar, "karar_nedeni": self.karar_nedeni,
            "puan": self.puan, "sayim": self.sayim(),
            "bulgular": [b.sozluk() for b in self.sirali_bulgular()],
            "izinler": self.izinler, "izleyiciler": self.izleyiciler, "sirlar": self.sirlar,
            "ag": self.ag, "sertifika": self.sertifika, "bilesenler": self.bilesenler,
            "uyarilar": self.uyarilar,
        }
