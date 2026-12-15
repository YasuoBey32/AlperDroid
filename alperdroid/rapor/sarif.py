# -*- coding: utf-8 -*-
"""SARIF 2.1.0 çıktısı (GitHub Code Scanning, VS Code SARIF Viewer, DefectDojo uyumlu)."""
from __future__ import annotations

import os
import re

from .. import __version__

SEVIYE_DUZEY = {"KRİTİK": "error", "YÜKSEK": "error", "ORTA": "warning", "DÜŞÜK": "note", "BİLGİ": "note"}
# GitHub "security-severity" (0.0-10.0)
SEVIYE_PUAN = {"KRİTİK": "9.5", "YÜKSEK": "8.0", "ORTA": "5.5", "DÜŞÜK": "3.0", "BİLGİ": "0.0"}
MANIFEST_KATEGORILERI = {"izin", "izin_kombinasyonu", "bilesen", "yetenek", "yapilandirma", "kalicilik"}


def _kural_kimligi(b):
    k = re.sub(r"[^A-Za-z0-9_.:-]+", "-", (b.get("kimlik") or b.get("kategori") or "genel"))
    return "AD-" + k.strip("-")[:80]


def analiz_sarif(sonuc) -> dict:
    d = sonuc.sozluk()
    apk = os.path.basename(d["dosya"])
    kurallar, kural_sira, sonuclar = [], {}, []
    for b in d["bulgular"]:
        kid = _kural_kimligi(b)
        if kid not in kural_sira:
            kural_sira[kid] = len(kurallar)
            kurallar.append({
                "id": kid, "name": b["kategori"],
                "shortDescription": {"text": b["baslik"]},
                "fullDescription": {"text": b["aciklama"] or b["baslik"]},
                "help": {"text": b["oneri"] or "Bulguyu inceleyin.",
                         "markdown": "**Öneri:** %s" % (b["oneri"] or "Bulguyu inceleyin.")},
                "defaultConfiguration": {"level": SEVIYE_DUZEY[b["seviye"]]},
                "properties": {"tags": ["security", "android", b["kategori"]],
                               "security-severity": SEVIYE_PUAN[b["seviye"]], "precision": "medium"},
            })
        hedef = "AndroidManifest.xml" if b["kategori"] in MANIFEST_KATEGORILERI else apk
        sonuclar.append({
            "ruleId": kid, "ruleIndex": kural_sira[kid], "level": SEVIYE_DUZEY[b["seviye"]],
            "message": {"text": "[%s] %s. %s" % (b["seviye"], b["baslik"], b["aciklama"])},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": hedef}},
                           "logicalLocations": [{"name": d["uygulama"].get("paket") or apk, "kind": "module"}]}],
            "properties": {"seviye": b["seviye"], "kanit": b["kanit"][:10], "etki": b["etki"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AlperDroid", "version": __version__, "semanticVersion": __version__,
                                "informationUri": "https://github.com/YasuoBey32/AlperDroid",
                                "organization": "Eren Yılmaz (@YasuoBey32)", "rules": kurallar}},
            "artifacts": [{"location": {"uri": apk}, "hashes": {"sha-256": d["uygulama"].get("sha256")},
                           "length": d["uygulama"].get("boyut")}],
            "results": sonuclar,
            "properties": {"paket": d["uygulama"].get("paket"), "karar": d["karar"], "puan": d["puan"]},
        }],
    }
