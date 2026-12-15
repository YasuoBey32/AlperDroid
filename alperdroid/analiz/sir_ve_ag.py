# -*- coding: utf-8 -*-
"""Gömülü sırlar (API anahtarları, jetonlar) ve ağ göstergeleri (URL, IP, e-posta)."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from ..veri.desenler import (SIR_DESENLERI_DERLI, URL_RE, IP_RE, EPOSTA_RE, ZARARSIZ_IPLER,
                             GURULTU_ALANLARI)

AZAMI_DIZE_BOYU = 20000


def maskele(deger: str, goster: int = 4) -> str:
    """Sırrı maskeler: 'AIzaSyD...' -> 'AIza••••••••Xy3Q'"""
    deger = deger.strip()
    if len(deger) <= goster * 2 + 2:
        return deger[:2] + "•" * max(3, len(deger) - 2)
    return deger[:goster] + "•" * min(12, len(deger) - goster * 2) + deger[-goster:]


def eposta_maskele(e: str) -> str:
    kul, _, alan = e.partition("@")
    if len(kul) <= 2:
        return kul[:1] + "***@" + alan
    return kul[:2] + "***@" + alan


def _kaynaklar(baglam):
    """(kaynak_adı, metin) üreteci. Hız için dizeler satır satır birleştirilmiş bloklar halinde gelir;
    desenlerin hiçbiri satır sonunu aşmaz."""
    yield "DEX dizesi", "\n".join(s for s in baglam.dizeler if 6 <= len(s) <= AZAMI_DIZE_BOYU)
    res = [d for _a, d in baglam.kaynak_dizeleri if d and len(d) >= 6]
    if res:
        yield "resources.arsc", "\n".join(res)
    m = baglam.manifest
    meta = dict(m.uygulama_meta)
    for b in m.bilesenler:
        meta.update(b.meta)
    for k, v in meta.items():
        if isinstance(v, str) and len(v) >= 6:
            yield "manifest:" + k, v
    for ad, metin in baglam.apk.metin_dosyalari():
        yield ad, metin


def _satir(metin: str, bas: int, son: int) -> str:
    i = metin.rfind("\n", 0, bas) + 1
    j = metin.find("\n", son)
    return metin[i:j if j >= 0 else len(metin)]


def _ip_gecerli_mi(ip: str, kaynak_dize: str) -> bool:
    if ip in ZARARSIZ_IPLER:
        return False
    parcalar = ip.split(".")
    try:
        nums = [int(p) for p in parcalar]
    except ValueError:
        return False
    if nums[0] == 0 or all(n < 10 for n in nums):
        return False  # büyük olasılıkla sürüm numarası (1.2.3.4)
    s = kaynak_dize.strip()
    baglamda = ("://" + ip in s) or ("@" + ip in s) or s.startswith(ip + ":") or (ip + ":") in s
    # 1.x / 2.x ile başlayan çıplak değerler çoğunlukla ASN.1 OID'leridir (2.5.29.14, 1.3.101.112)
    if nums[0] in (1, 2) and not baglamda:
        return False
    # Dize yalnızca IP'den ya da IP içeren bir URL/host:port'tan oluşmalı
    if s != ip and "://" + ip not in s and "@" + ip not in s and not s.startswith(ip + ":") and \
            not s.startswith(ip + "/"):
        if len(s) > 64:
            return False
    return True


def analiz(baglam, sonuc):
    sirlar = {}
    urller = set()
    ipler = {}
    epostalar = set()

    for kaynak, metin in _kaynaklar(baglam):
        # --- sırlar ---
        for ad, rx, seviye, aciklama, oneri in SIR_DESENLERI_DERLI:
            for e in rx.finditer(metin):
                deger = e.group(0)
                anahtar = (ad, deger)
                if anahtar not in sirlar:
                    sirlar[anahtar] = {"tur": ad, "deger_maskeli": maskele(deger), "seviye": seviye,
                                       "kaynak": kaynak,
                                       "aciklama": aciklama, "oneri": oneri}
        # --- ağ ---
        if "://" in metin:
            for e in URL_RE.finditer(metin):
                u = e.group(0).rstrip(".,;:)'\"]")
                if len(u) < 300:
                    urller.add(u)
        for e in IP_RE.finditer(metin):
            ip = e.group(0).split(":")[0]
            if _ip_gecerli_mi(ip, _satir(metin, e.start(), e.end())):
                ipler.setdefault(ip, e.group(0))
        for e in EPOSTA_RE.finditer(metin):
            if len(_satir(metin, e.start(), e.end())) < 400:
                adr = e.group(0)
                alan = adr.split("@", 1)[1].lower()
                if alan.endswith((".png", ".jpg", ".so", ".xml", ".gif", ".webp")) or "example" in alan:
                    continue
                epostalar.add(adr)

    # --- URL sınıflandırma ---
    alanlar = set()
    acik = []
    temiz_url = []
    for u in sorted(urller):
        try:
            p = urlsplit(u)
            host = (p.hostname or "").lower()
        except ValueError:
            continue
        if not host or any(g in host or g in u for g in GURULTU_ALANLARI):
            continue
        if "%s" in u or "{" in u or "$" in host:
            continue  # biçim şablonu
        temiz_url.append(u)
        alanlar.add(host)
        if p.scheme in ("http", "ws", "ftp") and not _ozel_host(host) and not host.endswith(".onion"):
            acik.append(u)

    ip_listesi = []
    for ip, ham in sorted(ipler.items()):
        try:
            nesne = ipaddress.ip_address(ip)
        except ValueError:
            continue
        ip_listesi.append({"ip": ip, "ornek": ham, "ozel": nesne.is_private or nesne.is_loopback,
                           "genel": nesne.is_global})

    sonuc.ag = {
        "url": temiz_url[:500], "url_sayisi": len(temiz_url),
        "acik_url": acik[:200], "ip": ip_listesi[:100],
        "eposta": sorted(eposta_maskele(e) for e in epostalar)[:100],
        "alan_adlari": sorted(alanlar)[:500],
    }
    sonuc.sirlar = sorted(sirlar.values(), key=lambda s: ["KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK", "BİLGİ"].index(s["seviye"]))

    # --- Bulgular ---
    turler = {}
    for s in sonuc.sirlar:
        turler.setdefault(s["tur"], []).append(s)
    for tur, l in turler.items():
        ilk = l[0]
        sonuc.ekle(ilk["seviye"], "Gömülü sır: %s (%d)" % (tur, len(l)), ilk["aciklama"], ilk["oneri"],
                   kategori="sir", kanit=["%s  [%s]" % (s["deger_maskeli"], s["kaynak"]) for s in l[:8]],
                   etki="guvenlik", kimlik="sir:" + tur)

    if acik:
        sonuc.ekle("DÜŞÜK", "Şifresiz HTTP adresleri (%d)" % len(acik),
                   "Kodda https yerine http:// ile başlayan adresler var. Bu adreslere giden veri ağdaki herkes "
                   "tarafından okunabilir/değiştirilebilir.",
                   "Geliştiriciyseniz tüm uç noktaları HTTPS'e taşıyın.", kategori="ag",
                   kanit=acik[:10], etki="ikisi", kimlik="ag:http-url")

    genel_ipler = [i for i in ip_listesi if i["genel"]]
    if genel_ipler:
        portlu = [i for i in genel_ipler if ":" in i["ornek"] or "://" in i["ornek"]]
        sonuc.ekle("ORTA" if portlu else "DÜŞÜK", "Koda gömülü genel IP adresleri (%d)" % len(genel_ipler),
                   "Alan adı yerine doğrudan IP adresine bağlantı. Meşru uygulamalar nadiren yapar; zararlılarda "
                   "komuta-kontrol (C2) sunucusu adresi olarak sık görülür.",
                   "IP adreslerini AbuseIPDB / VirusTotal'da sorgulayın.", kategori="ag",
                   kanit=[i["ornek"] for i in genel_ipler[:10]], etki="guvenlik", kimlik="ag:ip")

    firebase = sorted({a for a in alanlar if a.endswith((".firebaseio.com", ".firebasedatabase.app"))})
    if firebase:
        sonuc.ekle("BİLGİ", "Firebase Realtime Database adresi",
                   "Uygulama bir Firebase veritabanı kullanıyor. Güvenlik kuralları yanlış yapılandırılırsa "
                   "('.read': true) tüm kullanıcı verisi herkese açık olabilir.",
                   "Geliştiriciyseniz Firebase konsolunda kuralların kimlik doğrulama gerektirdiğini doğrulayın.",
                   kategori="ag", kanit=firebase, etki="yok", kimlik="ag:firebase")


def _ozel_host(host: str) -> bool:
    if host in ("localhost",) or host.endswith((".local", ".lan", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False
