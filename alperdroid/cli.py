# -*- coding: utf-8 -*-
"""AlperDroid komut satırı arayüzü: argparse alt komutları + etkileşimli Türkçe menü."""
from __future__ import annotations

import argparse
import glob
import os
import sys

from . import __version__, renk as R
from . import rapor

CIKIS_HATA = 1
CIKIS_ESIK = 3


# ---------------------------------------------------------------------------
# Yardımcılar
# ---------------------------------------------------------------------------
def _apk_listesi(girdiler):
    """Dosya, klasör ve joker (*.apk) girdilerini APK yol listesine çevirir."""
    yollar = []
    for g in girdiler:
        if os.path.isdir(g):
            for kok, _d, dosyalar in os.walk(g):
                yollar.extend(os.path.join(kok, f) for f in sorted(dosyalar) if f.lower().endswith(".apk"))
        elif any(c in g for c in "*?["):
            yollar.extend(sorted(glob.glob(g)))
        else:
            yollar.append(g)
    gorulen, sonuc = set(), []
    for y in yollar:
        if y not in gorulen:
            gorulen.add(y)
            sonuc.append(y)
    return sonuc


def _analiz(yol, vt=False, vt_anahtar=None, sessiz=False):
    from .analiz import analiz_et
    if not sessiz:
        R.bilgi("Analiz ediliyor: %s" % R.camgobegi(yol))
    sonuc = analiz_et(yol)
    if vt:
        from . import virustotal
        anahtar = virustotal.anahtar_al(vt_anahtar)
        if not anahtar:
            R.uyari("VirusTotal sorgusu için VT_API_KEY ortam değişkenini tanımlayın (yalnızca hash gönderilir).")
        else:
            if not sessiz:
                R.bilgi("VirusTotal'da SHA-256 sorgulanıyor (dosya yüklenmez)…")
            virustotal.sonuca_ekle(sonuc, virustotal.sorgula(sonuc.bilgi["sha256"], anahtar))
    return sonuc


_KULLANILAN_KOKLER = set()


def _benzersiz_kok(sonuc):
    """Aynı paket+sürümden iki APK (ör. Play ve F-Droid derlemesi) raporların üzerine yazmasın."""
    kok = rapor.dosya_koku(sonuc)
    if kok in _KULLANILAN_KOKLER:
        kok = "%s_%s" % (kok, sonuc.bilgi.get("sha256", "")[:8])
    _KULLANILAN_KOKLER.add(kok)
    return kok


def _raporlari_yaz(sonuc, a, coklu=False):
    yazilan = []
    kok = _benzersiz_kok(sonuc) if (coklu or a.cikti) else None
    tekil = {"json": a.json, "html": a.html, "md": a.md, "sarif": a.sarif}
    for bicim, yol in tekil.items():
        if not yol:
            continue
        if coklu:  # birden çok APK: verilen yolu klasör kabul et
            yazilan.append(rapor.yaz(os.path.join(yol, kok + "." + bicim),
                                     rapor.icerik(sonuc, bicim)))
        else:
            yazilan.append(rapor.yaz(yol, rapor.icerik(sonuc, bicim)))
    if a.cikti:
        yazilan.extend(rapor.hepsini_yaz(sonuc, a.cikti, kok=kok))
    for y in yazilan:
        R.basari("Rapor yazıldı: %s" % y)
    return yazilan


# ---------------------------------------------------------------------------
# Komutlar
# ---------------------------------------------------------------------------
def komut_analiz(a):
    from .bicimler.apk import APKHatasi
    yollar = _apk_listesi(a.apk)
    if not yollar:
        R.hata("Analiz edilecek APK bulunamadı.")
        return CIKIS_HATA
    coklu = len(yollar) > 1
    sonuclar, hatalar = [], []
    for i, yol in enumerate(yollar):
        try:
            s = _analiz(yol, a.vt, a.vt_anahtar, sessiz=a.sessiz)
        except (APKHatasi, OSError) as h:
            R.hata("%s: %s" % (yol, h))
            hatalar.append((yol, str(h)))
            continue
        sonuclar.append(s)
        if not a.sessiz:
            rapor.analiz_raporu(s, ayrinti=a.ayrinti, afis=(i == 0))
        if a.json == "-":
            if not coklu:
                print(rapor.analiz_json(s, manifest=a.manifest))
            a_json, a.json = a.json, None
            _raporlari_yaz(s, a, coklu)
            a.json = a_json
        else:
            if a.json and a.manifest and not coklu:
                rapor.yaz(a.json, rapor.analiz_json(s, manifest=True))
                a_json, a.json = a.json, None
                _raporlari_yaz(s, a, coklu)
                a.json = a_json
                R.basari("Rapor yazıldı: %s" % a_json)
            else:
                _raporlari_yaz(s, a, coklu)
    if coklu and a.json == "-":
        import json as _json
        print(_json.dumps([s.sozluk() for s in sonuclar], ensure_ascii=False, indent=2, default=str))
    elif coklu:
        rapor.ozet_tablosu(sonuclar, hatalar)
    if not sonuclar:
        return CIKIS_HATA
    if a.esik is not None:
        dusuk = [s for s in sonuclar if min(s.puan["gizlilik"]["puan"], s.puan["guvenlik"]["puan"]) < a.esik]
        if dusuk:
            R.uyari("%d APK eşik puanın (%d) altında." % (len(dusuk), a.esik))
            return CIKIS_ESIK
    return 0 if not hatalar else CIKIS_HATA


def komut_karsilastir(a):
    from .bicimler.apk import APKHatasi
    from .karsilastir import karsilastir
    try:
        s1 = _analiz(a.apk1, sessiz=a.sessiz)
        s2 = _analiz(a.apk2, sessiz=a.sessiz)
    except (APKHatasi, OSError) as h:
        R.hata(str(h))
        return CIKIS_HATA
    k = karsilastir(s1, s2)
    if not a.sessiz:
        rapor.karsilastirma_raporu(k)
    for bicim in ("json", "html", "md"):
        yol = getattr(a, bicim)
        if yol == "-":
            print(rapor.karsilastirma_icerik(k, bicim))
        elif yol:
            R.basari("Rapor yazıldı: %s" % rapor.yaz(yol, rapor.karsilastirma_icerik(k, bicim)))
    return 0


def komut_cihaz(a):
    from . import cihaz
    print(R.afis())
    R.uyari(cihaz.YASAL_UYARI)
    if not a.onay:
        R.hata("Devam etmek için --onay bayrağı ile bu cihazın sahibi olduğunuzu/izniniz olduğunu onaylayın.")
        return CIKIS_HATA
    try:
        kip = cihaz.kip_sec(adb_zorla=a.adb)
    except cihaz.CihazHatasi as h:
        R.hata(str(h))
        return CIKIS_HATA
    R.bilgi("Kip: %s" % R.kalin(kip))

    def ilerleme(i, n, paket):
        R.bilgi("[%d/%d] %s" % (i, n, paket))

    try:
        sonuclar, hatalar = cihaz.tara(kip, lambda y: _analiz(y, a.vt, None, sessiz=True), filtre=a.paket,
                                       azami=a.azami, sistem=a.sistem, seri=a.seri, klasor=a.cikti,
                                       sakla=a.sakla, ilerleme=ilerleme)
    except cihaz.CihazHatasi as h:
        R.hata(str(h))
        return CIKIS_HATA
    if a.ayrinti:
        for s in sonuclar:
            rapor.analiz_raporu(s, ayrinti=False, afis=False)
    rapor.ozet_tablosu(sonuclar, hatalar)
    tehlikeli = [s for s in sonuclar if s.karar == "TEHLİKELİ"]
    if tehlikeli:
        R.uyari("%d uygulama TEHLİKELİ olarak işaretlendi: %s" % (
            len(tehlikeli), ", ".join(s.bilgi.get("paket") for s in tehlikeli)))
    else:
        R.basari("Bilinen stalkerware / bankacılık trojanı kalıbı bulunmadı.")
    if a.cikti:
        for s in sonuclar:
            rapor.hepsini_yaz(s, a.cikti, bicimler=("json", "html"))
        R.basari("Raporlar: %s" % a.cikti)
    return 0


def komut_izin(a):
    from .veri.izinler import IZINLER, izin_bilgisi, KORUMA_TR
    if a.ad and not a.ara:
        ad = a.ad if "." in a.ad else "android.permission." + a.ad.upper()
        i = izin_bilgisi(ad)
        print(R.kalin(i["baslik"]) + "  " + R.gri(i["ad"]))
        print("  Risk     : %s/10" % i["risk"])
        print("  Koruma   : %s" % KORUMA_TR.get(i["koruma"], i["koruma"]))
        print("  Kategori : %s" % i["kategori"])
        print("  Açıklama : %s" % i["aciklama"])
        if not i["bilinen"]:
            R.uyari("Bu izin veritabanında yok; tahmini kayıt gösteriliyor.")
        return 0
    sorgu = (a.ara or a.ad or "").lower()
    kayitlar = [(ad, k) for ad, k in IZINLER.items()
                if not sorgu or sorgu in ad.lower() or sorgu in k[3].lower() or sorgu in k[4].lower()
                or sorgu in k[2].lower()]
    kayitlar.sort(key=lambda x: (-x[1][1], x[0]))
    for ad, (koruma, risk, kat, baslik, _ac) in kayitlar:
        renkf = R.kirmizi if risk >= 8 else (R.sari if risk >= 6 else (R.mavi if risk >= 3 else R.gri))
        print("%s %-36s %-14s %s" % (renkf("%2d" % risk), baslik[:36], kat[:14], R.gri(ad.replace("android.permission.", ""))))
    print(R.gri("\n%d / %d izin listelendi." % (len(kayitlar), len(IZINLER))))
    return 0


def komut_izleyiciler(a):
    from .veri.izleyiciler import IZLEYICILER
    sorgu = (a.ara or "").lower()
    kat = (a.kategori or "").lower()
    n = 0
    for ad, kategoriler, imzalar, _ag, web in sorted(IZLEYICILER, key=lambda x: x[0].lower()):
        if sorgu and sorgu not in ad.lower() and not any(sorgu in i.lower() for i in imzalar):
            continue
        if kat and not any(kat in k.lower() for k in kategoriler):
            continue
        n += 1
        print("%s %-40s %s" % (R.sari("◉"), ad[:40], R.gri(", ".join(kategoriler))))
        if a.ayrinti:
            print("    " + R.gri("imzalar: " + ", ".join(imzalar[:6])))
            if web:
                print("    " + R.gri(web))
    print(R.gri("\n%d / %d izleyici listelendi." % (n, len(IZLEYICILER))))
    return 0


def komut_ornek_apk(a):
    from . import uretici
    profiller = list(uretici.PROFILLER) if a.profil == "hepsi" else [a.profil]
    os.makedirs(a.cikti, exist_ok=True)
    for p in profiller:
        yol = os.path.join(a.cikti, "alperdroid_ornek_%s.apk" % p)
        uretici.ornek_apk(p, yol, tohum=a.tohum)
        R.basari("%s → %s  (%s)" % (R.kalin(p), yol, uretici.PROFILLER[p][1]))
    R.bilgi("Denemek için: alperdroid analiz %s" % os.path.join(a.cikti, "alperdroid_ornek_*.apk"))
    return 0


def komut_veritabani(_a):
    from .veri.izinler import IZINLER
    from .veri.izleyiciler import IZLEYICILER
    from .veri.stalkerware import STALKERWARE
    from .veri.bankalar import HEDEF_UYGULAMALAR, TURK_BANKALARI
    from .veri.desenler import SIR_DESENLERI, SUPHELI_APILER, C2_DESENLERI
    satirlar = [
        ("Android izni (Türkçe açıklamalı)", len(IZINLER)),
        ("İzleyici SDK (Exodus yöntemi)", len(IZLEYICILER)),
        ("İzleyici kod imzası", sum(len(i[2]) for i in IZLEYICILER)),
        ("Stalkerware ailesi (Echap IOC)", len(STALKERWARE)),
        ("Stalkerware paket adı", sum(len(s[2]) for s in STALKERWARE)),
        ("Stalkerware sertifika SHA-1", sum(len(s[3]) for s in STALKERWARE)),
        ("Stalkerware C2 alan adı", len({d for s in STALKERWARE for d in s[4]})),
        ("Trojan hedef uygulama (banka/kripto/ödeme)", len(HEDEF_UYGULAMALAR)),
        ("  bunların Türk bankası olanı", len(TURK_BANKALARI)),
        ("Gömülü sır deseni", len(SIR_DESENLERI)),
        ("Şüpheli API imzası", len(SUPHELI_APILER)),
        ("C2 altyapı deseni", len(C2_DESENLERI)),
    ]
    print(R.afis())
    for ad, n in satirlar:
        print("  %s %s" % (R.yesil(("%6d" % n)), ad))
    return 0


# ---------------------------------------------------------------------------
# Etkileşimli menü
# ---------------------------------------------------------------------------
def _sor(metin, varsayilan=""):
    try:
        y = input(R.yesil("  ➜ ") + metin + (R.gri(" [%s]" % varsayilan) if varsayilan else "") + ": ").strip()
    except EOFError:
        return varsayilan
    return y or varsayilan


def menu():
    print(R.afis())
    secenekler = [
        ("1", "APK analiz et (karne + bulgular)"),
        ("2", "APK analiz et ve HTML/JSON/MD/SARIF raporu kaydet"),
        ("3", "İki APK'yı karşılaştır"),
        ("4", "Telefonumdaki uygulamaları tara (Termux/ADB)"),
        ("5", "İzin sözlüğü (bir iznin ne işe yaradığını öğren)"),
        ("6", "İzleyici veritabanında ara"),
        ("7", "Test için örnek APK üret (temiz/reklamli/casus/banka)"),
        ("8", "Veritabanı istatistikleri"),
        ("0", "Çıkış"),
    ]
    while True:
        print()
        for k, m in secenekler:
            print("   %s %s" % (R.yesil("[%s]" % k), m))
        try:
            s = _sor("Seçimin", "1")
        except KeyboardInterrupt:
            print()
            return 0
        argv = None
        if s == "0":
            R.basari("Güle güle. Güvende kal!")
            return 0
        if s == "1":
            argv = ["analiz", _sor("APK yolu")]
        elif s == "2":
            argv = ["analiz", _sor("APK yolu"), "-o", _sor("Rapor klasörü", "alperdroid_rapor")]
        elif s == "3":
            argv = ["karsilastir", _sor("1. APK (eski/resmi)"), _sor("2. APK (yeni/şüpheli)"),
                    "--html", _sor("HTML rapor yolu", "karsilastirma.html")]
        elif s == "4":
            print("   " + R.sari("Yalnızca kendi cihazında kullan."))
            if _sor("Bu cihazın sahibi misin? (evet/hayır)", "hayır").lower() not in ("evet", "e", "yes", "y"):
                continue
            argv = ["cihaz", "--onay"]
        elif s == "5":
            argv = ["izin", _sor("İzin adı veya arama (ör. READ_SMS, konum)", "READ_SMS")]
        elif s == "6":
            argv = ["izleyiciler", "--ara", _sor("Arama (ör. facebook)", "facebook")]
        elif s == "7":
            argv = ["ornek-apk", _sor("Profil (temiz/reklamli/casus/banka/hepsi)", "hepsi"), "-o",
                    _sor("Klasör", "ornek_apkler")]
        elif s == "8":
            argv = ["veritabani"]
        else:
            R.uyari("Geçersiz seçim.")
            continue
        try:
            main(argv)
        except KeyboardInterrupt:
            print()
            R.uyari("İptal edildi.")


# ---------------------------------------------------------------------------
def ayristirici():
    p = argparse.ArgumentParser(
        prog="alperdroid",
        description="AlperDroid: Android APK güvenlik & gizlilik analizörü. \"Bu uygulama casus mu?\"",
        epilog="Örnek: alperdroid analiz uygulama.apk --html rapor.html  ·  Argümansız çalıştırınca Türkçe menü açılır.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--surum", "--version", action="version", version="AlperDroid %s" % __version__)
    p.add_argument("--renksiz", action="store_true", help="renkli çıktıyı kapat (NO_COLOR da çalışır)")
    alt = p.add_subparsers(dest="komut", metavar="KOMUT")

    an = alt.add_parser("analiz", help="bir veya daha fazla APK'yı analiz et")
    an.add_argument("apk", nargs="+", help="APK dosyası, klasör veya joker (*.apk)")
    an.add_argument("--json", metavar="YOL", help="JSON rapor ('-' = standart çıktı)")
    an.add_argument("--html", metavar="YOL", help="koyu temalı HTML rapor")
    an.add_argument("--md", metavar="YOL", help="Markdown rapor")
    an.add_argument("--sarif", metavar="YOL", help="SARIF 2.1.0 (GitHub Code Scanning)")
    an.add_argument("-o", "--cikti", metavar="KLASÖR", help="tüm biçimleri bu klasöre yaz")
    an.add_argument("-v", "--ayrinti", action="store_true", help="kanıtları ve BİLGİ bulgularını da göster")
    an.add_argument("-s", "--sessiz", action="store_true", help="terminal raporunu basma")
    an.add_argument("--manifest", action="store_true", help="JSON'a çözülmüş AndroidManifest.xml'i ekle")
    an.add_argument("--vt", action="store_true", help="VirusTotal'da SHA-256 sorgula (VT_API_KEY gerekir)")
    an.add_argument("--vt-anahtar", metavar="ANAHTAR", help=argparse.SUPPRESS)
    an.add_argument("--esik", type=int, metavar="PUAN",
                    help="puanlardan biri bunun altındaysa çıkış kodu 3 (CI için)")
    an.set_defaults(islev=komut_analiz)

    k = alt.add_parser("karsilastir", help="iki APK'yı karşılaştır (sürüm, Play↔F-Droid, resmi↔mod)")
    k.add_argument("apk1")
    k.add_argument("apk2")
    k.add_argument("--json", metavar="YOL")
    k.add_argument("--html", metavar="YOL")
    k.add_argument("--md", metavar="YOL")
    k.add_argument("-s", "--sessiz", action="store_true")
    k.set_defaults(islev=komut_karsilastir)

    c = alt.add_parser("cihaz", help="telefondaki yüklü uygulamaları tara (Termux veya ADB)")
    c.add_argument("--onay", action="store_true", help="cihazın sahibi olduğunuzu/izniniz olduğunu onaylar (zorunlu)")
    c.add_argument("--adb", action="store_true", help="Termux'ta olsa bile ADB kullan")
    c.add_argument("--seri", help="ADB cihaz seri numarası")
    c.add_argument("--paket", help="yalnızca adında bu ifade geçen paketler")
    c.add_argument("--azami", type=int, help="en fazla N uygulama")
    c.add_argument("--sistem", action="store_true", help="sistem uygulamalarını da dahil et")
    c.add_argument("-o", "--cikti", metavar="KLASÖR", help="her uygulama için JSON+HTML rapor klasörü")
    c.add_argument("--sakla", action="store_true", help="çekilen APK'ları rapor klasöründe sakla")
    c.add_argument("--vt", action="store_true", help="VirusTotal hash sorgusu")
    c.add_argument("-v", "--ayrinti", action="store_true")
    c.set_defaults(islev=komut_cihaz)

    i = alt.add_parser("izin", help="Türkçe izin sözlüğü")
    i.add_argument("ad", nargs="?", help="izin adı (READ_SMS) ya da arama kelimesi")
    i.add_argument("--ara", help="ad/açıklama/kategoride ara")
    i.set_defaults(islev=komut_izin)

    t = alt.add_parser("izleyiciler", help="izleyici SDK veritabanını listele/ara")
    t.add_argument("--ara", help="ad veya sınıf öneki")
    t.add_argument("--kategori", help="Reklam, Analitik, Profilleme, Konum, Kimlik, Çökme raporu…")
    t.add_argument("-v", "--ayrinti", action="store_true")
    t.set_defaults(islev=komut_izleyiciler)

    o = alt.add_parser("ornek-apk", help="test için sentetik APK üret (zararsız)")
    o.add_argument("profil", nargs="?", default="hepsi", choices=["temiz", "reklamli", "casus", "banka", "hepsi"])
    o.add_argument("-o", "--cikti", default="ornek_apkler", metavar="KLASÖR")
    o.add_argument("--tohum", type=int, default=None, help="tekrarlanabilir RSA anahtarı için tohum")
    o.set_defaults(islev=komut_ornek_apk)

    v = alt.add_parser("veritabani", help="gömülü veritabanı istatistikleri")
    v.set_defaults(islev=komut_veritabani)
    alt.add_parser("menu", help="etkileşimli Türkçe menü")
    return p


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    p = ayristirici()
    a = p.parse_args(argv)
    if a.renksiz:
        R.renk_ac(False)
    if not a.komut or a.komut == "menu":
        return menu()
    try:
        return a.islev(a)
    except KeyboardInterrupt:
        print()
        R.uyari("İptal edildi.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
