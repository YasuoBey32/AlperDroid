# -*- coding: utf-8 -*-
"""GitHub uyumlu Markdown raporları."""
from __future__ import annotations

from .. import __version__
from ..cekirdek import SEVIYELER

SIMGE = {"KRİTİK": "🟥", "YÜKSEK": "🔴", "ORTA": "🟠", "DÜŞÜK": "🔵", "BİLGİ": "⚪"}
KARAR_SIMGE = {"GÜVENLİ": "🟢", "DİKKAT": "🟡", "TEHLİKELİ": "🔴"}


def _h(x):
    return str("" if x is None else x).replace("|", "\\|").replace("\n", " ")


def analiz_md(sonuc) -> str:
    d = sonuc.sozluk()
    u = d["uygulama"]
    s = []
    s.append("# 🛡️ AlperDroid Raporu: %s\n" % _h(u.get("ad")))
    s.append("> %s **KARAR: %s** · %s\n" % (KARAR_SIMGE.get(d["karar"], ""), d["karar"], _h(d["karar_nedeni"])))
    s.append("| Karne | Puan | Not | Yorum |\n|---|---|---|---|")
    for alan, ad in (("gizlilik", "🔒 Gizlilik"), ("guvenlik", "🛡️ Güvenlik")):
        p = d["puan"][alan]
        s.append("| %s | **%d/100** | **%s** | %s |" % (ad, p["puan"], p["harf"], _h(p["yorum"])))
    s.append("\n**Bulgular:** " + " · ".join("%s %s: %d" % (SIMGE[x], x, d["sayim"][x]) for x in SEVIYELER) + "\n")
    s.append("## 📦 Uygulama\n\n| Alan | Değer |\n|---|---|")
    for k, v in (("Paket", "`%s`" % u.get("paket")), ("Sürüm", "%s (kod %s)" % (u.get("surum_adi"), u.get("surum_kodu"))),
                 ("Dosya", u.get("dosya_adi")), ("Boyut", "%.1f MB" % ((u.get("boyut") or 0) / 1048576.0)),
                 ("SHA-256", "`%s`" % u.get("sha256")),
                 ("Android", "min %s (API %s) · hedef %s (API %s)" % (u.get("min_android"), u.get("min_sdk"),
                                                                    u.get("hedef_android"), u.get("hedef_sdk"))),
                 ("İmza", ", ".join(u.get("imza_semalari") or []) or "YOK"),
                 ("İçerik", "%s izin · %s bileşen · %s DEX · %s sınıf" % (u.get("izin_sayisi"), u.get("bilesen_sayisi"),
                                                                       u.get("dex_sayisi"), u.get("sinif_sayisi"))),
                 ("Çerçeve", ", ".join(u.get("cerceveler") or []) or "—"),
                 ("VirusTotal", "[hash ile ara](%s)" % u.get("virustotal"))):
        s.append("| %s | %s |" % (k, _h(v)))
    s.append("\n## 🔎 Bulgular (%d)\n" % len(d["bulgular"]))
    if not d["bulgular"]:
        s.append("✅ Hiçbir bulgu yok.\n")
    for b in d["bulgular"]:
        s.append("### %s %s · %s\n" % (SIMGE[b["seviye"]], b["seviye"], b["baslik"]))
        if b["aciklama"]:
            s.append(b["aciklama"] + "\n")
        if b["oneri"]:
            s.append("**➜ Öneri:** " + b["oneri"] + "\n")
        if b["kanit"]:
            s.append("<details><summary>Kanıt</summary>\n\n```\n" + "\n".join(str(k) for k in b["kanit"][:10]) +
                     "\n```\n</details>\n")
    s.append("## 🔑 İzinler (%d)\n\n| Risk | İzin | Koruma | Açıklama |\n|---|---|---|---|" % len(d["izinler"]))
    for i in d["izinler"]:
        s.append("| %s | **%s**<br>`%s` | %s | %s |" % (i.get("risk"), _h(i.get("baslik")), i["ad"],
                                                    _h(i.get("koruma_tr") or i.get("koruma")), _h(i.get("aciklama"))))
    s.append("\n## 👁️ İzleyiciler (%d)\n" % len(d["izleyiciler"]))
    if d["izleyiciler"]:
        s.append("| İzleyici | Kategori | Eşleşen sınıf |\n|---|---|---|")
        for t in d["izleyiciler"]:
            s.append("| [%s](%s) | %s | `%s` |" % (_h(t["ad"]), t.get("web") or "", ", ".join(t["kategoriler"]),
                                                  t.get("eslesen")))
    else:
        s.append("✅ Bilinen izleyici SDK bulunmadı.")
    ag = d["ag"]
    s.append("\n## 🌐 Ağ\n\n**%d alan adı**, %d şifresiz HTTP adresi.\n" % (len(ag.get("alan_adlari", [])),
                                                                         len(ag.get("acik_url", []))))
    if ag.get("alan_adlari"):
        s.append("<details><summary>Alan adları</summary>\n\n" + "\n".join("- `%s`" % a for a in ag["alan_adlari"][:200])
                 + "\n</details>\n")
    if d["sirlar"]:
        s.append("## 🗝️ Gömülü sırlar (%d)\n\n| Seviye | Tür | Değer (maskeli) |\n|---|---|---|" % len(d["sirlar"]))
        for x in d["sirlar"]:
            s.append("| %s | %s | `%s` |" % (x.get("seviye"), _h(x.get("tur")), _h(x.get("deger_maskeli"))))
    s.append("\n## ✍️ İmza sertifikası\n")
    for c in d["sertifika"].get("sertifikalar", []):
        s.append("- **%s** · %s · %s · SHA-256 `%s`" % (_h(c.get("sahip")), c.get("anahtar"), c.get("imza_algoritmasi"),
                                                       c.get("sha256")))
    s.append("\n---\n*AlperDroid v%s · %s · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*\n"
             % (__version__, d["tarih"]))
    return "\n".join(s)


def karsilastirma_md(k) -> str:
    s = ["# 🔀 AlperDroid Karşılaştırma\n",
         "| | [1] | [2] |\n|---|---|---|",
         "| Dosya | `%s` | `%s` |" % (k["apk1"]["dosya"], k["apk2"]["dosya"]),
         "| Paket | `%s` | `%s` |" % (k["apk1"]["paket"], k["apk2"]["paket"]),
         "| Sürüm | %s | %s |" % (k["apk1"]["surum"], k["apk2"]["surum"]),
         "| Karar | %s %s | %s %s |" % (KARAR_SIMGE.get(k["apk1"]["karar"], ""), k["apk1"]["karar"],
                                      KARAR_SIMGE.get(k["apk2"]["karar"], ""), k["apk2"]["karar"]),
         "| Gizlilik | %d %s | %d %s |" % (k["puan"]["gizlilik"]["1"], k["puan"]["gizlilik"]["harf1"],
                                         k["puan"]["gizlilik"]["2"], k["puan"]["gizlilik"]["harf2"]),
         "| Güvenlik | %d %s | %d %s |" % (k["puan"]["guvenlik"]["1"], k["puan"]["guvenlik"]["harf1"],
                                         k["puan"]["guvenlik"]["2"], k["puan"]["guvenlik"]["harf2"]),
         "| İmzalayan | %s | %s |" % (", ".join(_h(c["sahip"]) for c in k["imza1"]) or "—",
                                      ", ".join(_h(c["sahip"]) for c in k["imza2"]) or "—")]
    for v in k["sayilar"].values():
        if v["1"] != v["2"]:
            s.append("| %s | %s | %s (%+d) |" % (v["ad"], v["1"], v["2"], v["fark"]))
    s.append("\n## Özet\n")
    s.extend("- " + y for y in k["yorum"])
    for baslik, anahtar in (("İzinler", "izinler"), ("İzleyiciler", "izleyiciler")):
        x = k[anahtar]
        s.append("\n## %s (+%d / -%d)\n" % (baslik, len(x["eklenen"]), len(x["kaldirilan"])))
        s.extend("- ➕ `%s`" % i["ad"] for i in x["eklenen"])
        s.extend("- ➖ `%s`" % i["ad"] for i in x["kaldirilan"])
        if not x["eklenen"] and not x["kaldirilan"]:
            s.append("Fark yok.")
    s.append("\n## Bulgu farkı\n")
    s.extend("- ➕ %s %s · %s" % (SIMGE[b["seviye"]], b["seviye"], b["baslik"]) for b in k["bulgular"]["eklenen"])
    s.extend("- ➖ %s %s · %s" % (SIMGE[b["seviye"]], b["seviye"], b["baslik"]) for b in k["bulgular"]["kaldirilan"])
    x = k["alan_adlari"]
    if x["eklenen"] or x["kaldirilan"]:
        s.append("\n## Alan adları (+%d / -%d)\n" % (len(x["eklenen"]), len(x["kaldirilan"])))
        s.extend("- ➕ `%s`" % a for a in x["eklenen"][:60])
        s.extend("- ➖ `%s`" % a for a in x["kaldirilan"][:60])
    s.append("\n---\n*AlperDroid v%s · Eren Yılmaz ([@YasuoBey32](https://github.com/YasuoBey32))*\n" % __version__)
    return "\n".join(s)
