# -*- coding: utf-8 -*-
"""Renkli terminal raporu (analiz + karşılaştırma)."""
from __future__ import annotations

import shutil
import textwrap

from ..cekirdek import SEVIYELER
from .. import renk as R


def _genislik():
    return max(60, min(110, shutil.get_terminal_size((100, 24)).columns))


def _sar(metin, girinti, genislik):
    return textwrap.fill(str(metin), width=genislik, initial_indent=girinti, subsequent_indent=girinti,
                         break_long_words=True, break_on_hyphens=False)


def _boyut(n):
    n = float(n or 0)
    for birim in ("B", "KB", "MB", "GB"):
        if n < 1024 or birim == "GB":
            return ("%.0f %s" % (n, birim)) if birim == "B" else ("%.1f %s" % (n, birim))
        n /= 1024


def _baslik(metin, g):
    print()
    print(R.yesil("┌─ ") + R.kalin(metin) + " " + R.gri("─" * max(0, g - len(metin) - 4)))


def _satir(anahtar, deger, g=22):
    print("  " + R.gri(anahtar.ljust(g)) + " " + str(deger))


def analiz_raporu(sonuc, ayrinti=False, azami_bulgu=None, afis=True):
    """AnalizSonucu'nu terminale yazar. ayrinti=True kanıtları ve BİLGİ seviyesini de gösterir."""
    g = _genislik()
    d = sonuc.bilgi
    if afis:
        print(R.afis())
    _baslik("UYGULAMA", g)
    ad = d.get("ad") or "?"
    if d.get("ad_tr") and d.get("ad_tr") != ad:
        ad += " / " + d["ad_tr"]
    _satir("Ad", R.kalin(ad))
    _satir("Paket", R.camgobegi(d.get("paket")))
    _satir("Sürüm", "%s (kod %s)" % (d.get("surum_adi") or "?", d.get("surum_kodu")))
    _satir("Android", "min %s (API %s)  ·  hedef %s (API %s)" % (d.get("min_android"), d.get("min_sdk"),
                                                               d.get("hedef_android"), d.get("hedef_sdk")))
    _satir("Dosya", "%s  ·  %s" % (d.get("dosya_adi"), _boyut(d.get("boyut"))))
    _satir("SHA-256", R.gri(d.get("sha256")))
    _satir("İçerik", "%d izin · %d bileşen · %d DEX · %d sınıf · %d yerel kütüphane" % (
        d.get("izin_sayisi", 0), d.get("bilesen_sayisi", 0), d.get("dex_sayisi", 0), d.get("sinif_sayisi", 0),
        d.get("yerel_kutuphane_sayisi", 0)))
    if d.get("cerceveler"):
        _satir("Çerçeve", ", ".join(d["cerceveler"]))
    _satir("İmza", " + ".join(d.get("imza_semalari") or []) or R.kirmizi("YOK"))
    if sonuc.sertifika.get("sertifikalar"):
        c = sonuc.sertifika["sertifikalar"][0]
        _satir("Sertifika", "%s · %s · %s" % (c.get("sahip_cn") or c.get("sahip") or "?", c.get("anahtar"),
                                             c.get("imza_algoritmasi")))
    if d.get("yetenekler"):
        _satir("Yetenekler", ", ".join(d["yetenekler"]))

    # --- Karne ---
    _baslik("KARNE", g)
    for alan, ad in (("gizlilik", "Gizlilik"), ("guvenlik", "Güvenlik")):
        p = sonuc.puan.get(alan, {})
        puan = p.get("puan", 0)
        renkf = R.yesil if puan >= 80 else (R.sari if puan >= 55 else R.kirmizi)
        print("  %s %s %s  %s  %s" % (R.gri(ad.ljust(10)), R.cubuk(puan, 24), renkf(("%3d/100" % puan)),
                                      R.kalin(renkf(p.get("harf", "?"))), R.gri(p.get("yorum", ""))))
    say = sonuc.sayim()
    print("  " + "  ".join(R.SEVIYE_RENK[s](" %s %d " % (s, say[s])) for s in SEVIYELER))
    karar = sonuc.karar
    print()
    print("  " + R.KARAR_RENK.get(karar, R.kalin)("  KARAR: %s  " % karar) + "  " + R.kalin(sonuc.karar_nedeni))

    # --- Bulgular ---
    bulgular = [b for b in sonuc.sirali_bulgular() if ayrinti or b.seviye != "BİLGİ"]
    gizli = len(sonuc.bulgular) - len(bulgular)
    if azami_bulgu and len(bulgular) > azami_bulgu:
        gizli += len(bulgular) - azami_bulgu
        bulgular = bulgular[:azami_bulgu]
    _baslik("BULGULAR (%d)" % len(sonuc.bulgular), g)
    if not sonuc.bulgular:
        print("  " + R.yesil("✔ Hiçbir bulgu yok. Tertemiz."))
    for b in bulgular:
        renkf = R.SEVIYE_RENK[b.seviye]
        print("  " + renkf("%s %-6s" % (R.SEVIYE_SIMGE[b.seviye], b.seviye)) + " " + R.kalin(b.baslik))
        if b.aciklama and (ayrinti or b.seviye in ("KRİTİK", "YÜKSEK", "ORTA")):
            print(R.gri(_sar(b.aciklama, "           ", g - 2)))
        if b.oneri and (ayrinti or b.seviye in ("KRİTİK", "YÜKSEK")):
            print(R.yesil(_sar("➜ " + b.oneri, "           ", g - 2)))
        if ayrinti and b.kanit:
            for k in b.kanit[:5]:
                print("           " + R.camgobegi("· ") + R.gri(str(k)[:g - 14]))
    if gizli:
        print("  " + R.gri("… %d bulgu daha (tümü için -v / --ayrinti ya da HTML/JSON rapor)." % gizli))

    # --- İzinler ---
    riskli = [i for i in sonuc.izinler if i.get("risk", 0) >= 6]
    _baslik("İZİNLER (%d, %d yüksek riskli)" % (len(sonuc.izinler), len(riskli)), g)
    gosterilecek = sonuc.izinler if ayrinti else riskli[:15]
    for i in gosterilecek:
        risk = i.get("risk", 0)
        renkf = R.kirmizi if risk >= 8 else (R.sari if risk >= 6 else (R.mavi if risk >= 3 else R.gri))
        print("  %s %s %s" % (renkf("%2d" % risk), (i.get("baslik") or "").ljust(34)[:34],
                              R.gri(i["ad"].replace("android.permission.", ""))))
    if not ayrinti and len(sonuc.izinler) > len(gosterilecek):
        print("  " + R.gri("… diğer %d izin düşük riskli." % (len(sonuc.izinler) - len(gosterilecek))))

    # --- İzleyiciler ---
    _baslik("İZLEYİCİLER (%d)" % len(sonuc.izleyiciler), g)
    if not sonuc.izleyiciler:
        print("  " + R.yesil("✔ Bilinen izleyici SDK bulunmadı."))
    for t in sonuc.izleyiciler:
        print("  " + R.sari("◉ ") + t["ad"].ljust(36)[:36] + " " + R.gri(", ".join(t["kategoriler"])))

    # --- Ağ ---
    ag = sonuc.ag
    alanlar = ag.get("alan_adlari", [])
    _baslik("AĞ (%d alan adı, %d URL, %d şifresiz)" % (len(alanlar), ag.get("url_sayisi", len(ag.get("url", []))),
                                                       len(ag.get("acik_url", []))), g)
    for a in alanlar[:(60 if ayrinti else 12)]:
        print("  " + R.camgobegi("→ ") + a)
    if len(alanlar) > (60 if ayrinti else 12):
        print("  " + R.gri("… %d alan adı daha" % (len(alanlar) - (60 if ayrinti else 12))))
    if sonuc.sirlar:
        _baslik("GÖMÜLÜ SIRLAR (%d)" % len(sonuc.sirlar), g)
        for s in sonuc.sirlar[:15]:
            print("  " + R.SEVIYE_RENK.get(s.get("seviye", "ORTA"), R.sari)("%-6s" % s.get("seviye")) + " " +
                  s.get("tur", "") + "  " + R.gri(s.get("deger_maskeli", "")))
    vt = sonuc.bilgi.get("virustotal_sonuc")
    if vt:
        _baslik("VIRUSTOTAL", g)
        if vt.get("bulundu"):
            st = vt.get("istatistik", {})
            renkf = R.kirmizi if st.get("malicious") else R.yesil
            print("  " + renkf("%d/%d motor zararlı dedi" % (st.get("malicious", 0), vt.get("toplam", 0))) +
                  (("  ·  " + vt["etiket"]) if vt.get("etiket") else ""))
        else:
            print("  " + R.gri(vt.get("mesaj", "Kayıt yok")))
    if sonuc.uyarilar:
        _baslik("AYRIŞTIRMA UYARILARI (%d)" % len(sonuc.uyarilar), g)
        for u in sonuc.uyarilar[:(50 if ayrinti else 6)]:
            print("  " + R.sari("! ") + R.gri(u))
    print()
    print(R.gri("  Süre: %.2f sn  ·  VirusTotal: %s" % (sonuc.sure, sonuc.bilgi.get("virustotal", ""))))


def ozet_tablosu(sonuclar, hatalar=None):
    """Birden çok APK için tek satırlık özet tablosu."""
    g = _genislik()
    _baslik("ÖZET (%d APK)" % len(sonuclar), g)
    print("  " + R.gri("%-34s %-9s %-9s %-10s %4s %4s" % ("Uygulama", "Gizlilik", "Güvenlik", "Karar", "İzl.", "Krt")))
    for s in sorted(sonuclar, key=lambda x: (x.puan["guvenlik"]["puan"] + x.puan["gizlilik"]["puan"])):
        ad = (s.bilgi.get("ad") or s.bilgi.get("paket") or "?")[:34]
        gz, gv = s.puan["gizlilik"], s.puan["guvenlik"]
        print("  %-34s %s %s %s %4d %4d" % (
            ad, ("%3d %-4s" % (gz["puan"], gz["harf"])).ljust(9), ("%3d %-4s" % (gv["puan"], gv["harf"])).ljust(9),
            R.KARAR_RENK.get(s.karar, R.kalin)((" " + s.karar + " ").ljust(10)), len(s.izleyiciler),
            s.sayim()["KRİTİK"]))
    for yol, h in (hatalar or []):
        print("  " + R.kirmizi("✖ %s: %s" % (yol, h)))


def karsilastirma_raporu(k, afis=True):
    g = _genislik()
    if afis:
        print(R.afis())
    _baslik("KARŞILAŞTIRMA", g)
    for n in ("1", "2"):
        a = k["apk" + n]
        print("  %s %s  %s  %s  %s" % (R.kalin("[%s]" % n), R.camgobegi(a["dosya"]), a["paket"], a["surum"] or "",
                                        R.KARAR_RENK.get(a["karar"], R.kalin)(" " + a["karar"] + " ")))
    _baslik("ÖZET", g)
    for y in k["yorum"]:
        renkf = R.kirmizi if ("FARKLI" in y or "ciddi" in y) else R.yesil
        print(renkf(_sar("• " + y, "  ", g - 2)))
    _baslik("PUANLAR", g)
    for alan, ad in (("gizlilik", "Gizlilik"), ("guvenlik", "Güvenlik")):
        p = k["puan"][alan]
        f = p["fark"]
        fark = (R.yesil if f > 0 else (R.kirmizi if f < 0 else R.gri))("%+d" % f)
        print("  %-10s %3d %-3s → %3d %-3s  %s" % (ad, p["1"], p["harf1"], p["2"], p["harf2"], fark))
    _baslik("SAYILAR", g)
    for v in k["sayilar"].values():
        if v["1"] == v["2"]:
            continue
        x, y = (_boyut(v["1"]), _boyut(v["2"])) if v["ad"].startswith("Boyut") else (v["1"], v["2"])
        print("  %-18s %12s → %-12s %s" % (v["ad"], x, y, R.gri("%+d" % v["fark"]) if not v["ad"].startswith("Boyut")
                                           else R.gri(("%+.1f MB" % (v["fark"] / 1048576.0)))))
    for baslik, anahtar, alan in (("İZİNLER", "izinler", "ad"), ("İZLEYİCİLER", "izleyiciler", "ad")):
        e, kl = k[anahtar]["eklenen"], k[anahtar]["kaldirilan"]
        if not e and not kl:
            continue
        _baslik("%s (+%d / -%d)" % (baslik, len(e), len(kl)), g)
        for x in e:
            print("  " + R.kirmizi("+ ") + x[alan] + (R.gri("  (risk %s)" % x["risk"]) if "risk" in x else ""))
        for x in kl:
            print("  " + R.yesil("- ") + x[alan])
    e, kl = k["bulgular"]["eklenen"], k["bulgular"]["kaldirilan"]
    if e or kl:
        _baslik("BULGULAR (yalnız 2'de: %d / yalnız 1'de: %d)" % (len(e), len(kl)), g)
        for b in e:
            print("  " + R.kirmizi("+ ") + R.SEVIYE_RENK[b["seviye"]]("%-6s" % b["seviye"]) + " " + b["baslik"])
        for b in kl:
            print("  " + R.yesil("- ") + R.SEVIYE_RENK[b["seviye"]]("%-6s" % b["seviye"]) + " " + b["baslik"])
    e, kl = k["alan_adlari"]["eklenen"], k["alan_adlari"]["kaldirilan"]
    if e or kl:
        _baslik("ALAN ADLARI (+%d / -%d)" % (len(e), len(kl)), g)
        for x in e[:25]:
            print("  " + R.kirmizi("+ ") + x)
        for x in kl[:25]:
            print("  " + R.yesil("- ") + x)
    print()
