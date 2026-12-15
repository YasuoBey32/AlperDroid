# -*- coding: utf-8 -*-
"""Rapor üreticileri: terminal, JSON, koyu temalı HTML, Markdown ve SARIF."""
from __future__ import annotations

import json
import os

from .html import analiz_html, karsilastirma_html
from .markdown import analiz_md, karsilastirma_md
from .sarif import analiz_sarif
from .terminal import analiz_raporu, karsilastirma_raporu, ozet_tablosu

BICIMLER = ("json", "html", "md", "sarif")


def analiz_json(sonuc, manifest=False) -> str:
    d = sonuc.sozluk()
    if manifest and getattr(sonuc, "manifest_xml", None):
        d["manifest_xml"] = sonuc.manifest_xml
    return json.dumps(d, ensure_ascii=False, indent=2, default=str)


def icerik(sonuc, bicim: str) -> str:
    """Analiz sonucunu istenen biçimde metne çevirir."""
    if bicim == "json":
        return analiz_json(sonuc)
    if bicim == "html":
        return analiz_html(sonuc)
    if bicim == "md":
        return analiz_md(sonuc)
    if bicim == "sarif":
        return json.dumps(analiz_sarif(sonuc), ensure_ascii=False, indent=2)
    raise ValueError("Bilinmeyen biçim: %s" % bicim)


def karsilastirma_icerik(k, bicim: str) -> str:
    if bicim == "json":
        return json.dumps(k, ensure_ascii=False, indent=2, default=str)
    if bicim == "html":
        return karsilastirma_html(k)
    if bicim == "md":
        return karsilastirma_md(k)
    raise ValueError("Karşılaştırma için desteklenmeyen biçim: %s" % bicim)


def yaz(yol: str, metin: str) -> str:
    klasor = os.path.dirname(os.path.abspath(yol))
    os.makedirs(klasor, exist_ok=True)
    with open(yol, "w", encoding="utf-8") as f:
        f.write(metin)
    return yol


def dosya_koku(sonuc) -> str:
    """Rapor dosya adı kökü: paket_surum (dosya sistemi için güvenli)."""
    b = sonuc.bilgi
    kok = "%s_%s" % (b.get("paket") or "apk", b.get("surum_adi") or b.get("surum_kodu") or "")
    return "".join(c if (c.isalnum() or c in "._-") else "_" for c in kok).strip("_") or "rapor"


def hepsini_yaz(sonuc, klasor: str, bicimler=BICIMLER, kok=None):
    """Seçilen tüm biçimleri klasöre yazar; yazılan yolların listesini döndürür."""
    kok = os.path.join(klasor, kok or dosya_koku(sonuc))
    uzanti = {"json": ".json", "html": ".html", "md": ".md", "sarif": ".sarif"}
    return [yaz(kok + uzanti[b], icerik(sonuc, b)) for b in bicimler]


__all__ = ["analiz_raporu", "karsilastirma_raporu", "ozet_tablosu", "analiz_json", "analiz_html", "analiz_md",
           "analiz_sarif", "karsilastirma_html", "karsilastirma_md", "icerik", "karsilastirma_icerik", "yaz",
           "hepsini_yaz", "dosya_koku", "BICIMLER"]
