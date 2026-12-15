# -*- coding: utf-8 -*-
"""İsteğe bağlı VirusTotal hash sorgusu (API v3).

GİZLİLİK: APK dosyası ASLA yüklenmez; yalnızca SHA-256 özeti sorgulanır. Sorgu yalnızca
kullanıcı --vt bayrağını verdiğinde ve VT_API_KEY ortam değişkeni (veya --vt-anahtar)
tanımlıysa yapılır. Ücretsiz anahtar: https://www.virustotal.com/gui/join-us
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from .cekirdek import Bulgu

API = "https://www.virustotal.com/api/v3/files/%s"
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def anahtar_al(acik=None):
    return (acik or os.environ.get("VT_API_KEY") or "").strip()


def yaniti_coz(veri: dict) -> dict:
    """VT API v3 /files yanıtını sade bir sözlüğe çevirir (ağsız test edilebilir)."""
    nit = (veri.get("data") or {}).get("attributes") or {}
    st = nit.get("last_analysis_stats") or {}
    toplam = sum(v for v in st.values() if isinstance(v, int))
    sinif = nit.get("popular_threat_classification") or {}
    etiket = sinif.get("suggested_threat_label") or ""
    motorlar = []
    for motor, s in (nit.get("last_analysis_results") or {}).items():
        if s.get("category") == "malicious" and s.get("result"):
            motorlar.append("%s: %s" % (motor, s["result"]))
    return {"bulundu": True, "istatistik": {k: st.get(k, 0) for k in ("malicious", "suspicious", "harmless",
                                                                         "undetected", "timeout")},
            "toplam": toplam, "etiket": etiket, "itibar": nit.get("reputation"),
            "adlar": (nit.get("names") or [])[:5], "motorlar": sorted(motorlar)[:12],
            "ilk_gorulme": nit.get("first_submission_date"), "son_analiz": nit.get("last_analysis_date")}


def sorgula(sha256: str, anahtar: str, zaman_asimi: float = 20.0) -> dict:
    if not SHA256_RE.match(sha256 or ""):
        return {"bulundu": False, "mesaj": "Geçersiz SHA-256"}
    if not anahtar:
        return {"bulundu": False, "mesaj": "VT_API_KEY tanımlı değil; sorgu atlandı."}
    istek = urllib.request.Request(API % sha256.lower(), headers={"x-apikey": anahtar,
                                                                   "User-Agent": "AlperDroid/1.0"})
    try:
        with urllib.request.urlopen(istek, timeout=zaman_asimi) as y:
            return yaniti_coz(json.loads(y.read().decode("utf-8")))
    except urllib.error.HTTPError as h:
        if h.code == 404:
            return {"bulundu": False, "mesaj": "VirusTotal bu dosyayı hiç görmemiş (yeni/özel derleme olabilir)."}
        if h.code in (401, 403):
            return {"bulundu": False, "mesaj": "VirusTotal API anahtarı geçersiz (HTTP %d)." % h.code}
        if h.code == 429:
            return {"bulundu": False, "mesaj": "VirusTotal kota sınırı aşıldı (dakikada 4 istek)."}
        return {"bulundu": False, "mesaj": "VirusTotal HTTP %d" % h.code}
    except (urllib.error.URLError, OSError, ValueError) as h:
        return {"bulundu": False, "mesaj": "VirusTotal'a ulaşılamadı: %s" % h}


def sonuca_ekle(sonuc, vt: dict):
    """VT sonucunu analize işler; zararlı tespiti varsa bulgu ekleyip puanı yeniden hesaplar."""
    sonuc.bilgi["virustotal_sonuc"] = vt
    if not vt.get("bulundu"):
        return
    m = vt["istatistik"].get("malicious", 0)
    kanit = ["%d/%d motor" % (m, vt.get("toplam", 0))] + vt.get("motorlar", [])[:6]
    if m >= 5:
        sonuc.ekle(Bulgu("KRİTİK", "VirusTotal: %d antivirüs motoru zararlı diyor" % m,
                         "Dosyanın SHA-256 özeti VirusTotal'da %d motor tarafından zararlı olarak işaretlenmiş%s."
                         % (m, (" (%s)" % vt["etiket"]) if vt.get("etiket") else ""),
                         "Bu APK'yı kurmayın; kuruluysa kaldırın ve hesap şifrelerinizi değiştirin.",
                         kategori="zararli", kanit=kanit, etki="ikisi", kimlik="vt:zararli"))
    elif m >= 1:
        sonuc.ekle(Bulgu("YÜKSEK", "VirusTotal: %d motor şüpheli buldu" % m,
                         "Az sayıda motorun tespiti yanlış pozitif olabilir; ancak dikkatle değerlendirilmelidir.",
                         "Motorların verdiği adları inceleyin; uygulamayı yalnızca resmi kaynaktan kurun.",
                         kategori="vt", kanit=kanit, etki="guvenlik", kimlik="vt:supheli"))
    else:
        sonuc.ekle(Bulgu("BİLGİ", "VirusTotal: hiçbir motor zararlı demedi (0/%d)" % vt.get("toplam", 0),
                         "Temiz VT sonucu yeni/hedefli zararlıları dışlamaz.", "", kategori="vt",
                         kanit=kanit[:1], etki="yok", kimlik="vt:temiz"))
    sonuc.puanla()
