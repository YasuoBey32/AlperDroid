# -*- coding: utf-8 -*-
"""AlperDroid birim testleri. Ağ gerektirmez; tüm APK'lar uretici ile anında üretilir.

Çalıştırma:  python -m unittest discover -s testler -v
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from html.parser import HTMLParser

KOK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, KOK)

from alperdroid import uretici, rapor, cihaz, virustotal  # noqa: E402
from alperdroid.analiz import analiz_et  # noqa: E402
from alperdroid.bicimler.apk import APK, APKHatasi  # noqa: E402
from alperdroid.bicimler.axml import AXML  # noqa: E402
from alperdroid.bicimler.dex import DEX, mutf8_coz  # noqa: E402
from alperdroid.bicimler.asn1 import Sertifika, pkcs7_sertifikalari  # noqa: E402
from alperdroid.cekirdek import AnalizSonucu, Bulgu, harf_notu  # noqa: E402
from alperdroid.karsilastir import karsilastir  # noqa: E402
from alperdroid.cli import main  # noqa: E402

VERI = os.path.join(KOK, "testler", "veri")
TOHUM = 1234


def sessiz(islev, *a, **k):
    tampon = io.StringIO()
    with contextlib.redirect_stdout(tampon), contextlib.redirect_stderr(io.StringIO()):
        donus = islev(*a, **k)
    return donus, tampon.getvalue()


class Ortak(unittest.TestCase):
    """Profil APK'larını bir kez üretip analiz eder (hızlı test için)."""
    klasor = None
    sonuclar = {}

    @classmethod
    def setUpClass(cls):
        if Ortak.klasor is None:
            Ortak.klasor = tempfile.mkdtemp(prefix="alperdroid_test_")
            for p in uretici.PROFILLER:
                yol = os.path.join(Ortak.klasor, p + ".apk")
                uretici.ornek_apk(p, yol, tohum=TOHUM)
                Ortak.sonuclar[p] = analiz_et(yol)

    def yol(self, p):
        return os.path.join(Ortak.klasor, p + ".apk")

    def basliklar(self, p):
        return [b.baslik for b in Ortak.sonuclar[p].bulgular]


# ---------------------------------------------------------------------------
class TestAyristiricilar(Ortak):
    def test_01_axml_gidis_donus(self):
        kok = uretici.Dugum("manifest", {"package": "tr.test.uygulama", "android:versionCode": 42,
                                         "android:versionName": "4.2"})
        kok.ekle(uretici.Dugum("uses-permission", {"android:name": "android.permission.CAMERA"}))
        kok.ekle(uretici.Dugum("application", {"android:label": "Çağrı Öğütücü", "android:debuggable": True}))
        x = AXML(uretici.axml_yaz(kok))
        self.assertEqual(x.kok.etiket, "manifest")
        self.assertEqual(x.kok.al("package"), "tr.test.uygulama")
        self.assertEqual(x.kok.al("versionCode"), 42)
        self.assertEqual(x.kok.bul("application")[0].al("label"), "Çağrı Öğütücü")
        self.assertIs(x.kok.bul("application")[0].al("debuggable"), True)
        self.assertEqual(x.uyarilar, [])
        self.assertIn('package="tr.test.uygulama"', x.xml())

    def test_02_dex_tablolari_ve_saglama(self):
        veri = uretici.dex_yaz(["Ltr/a/Bir;", "Ltr/a/Iki;"], [("Ljava/lang/Runtime;", "exec")],
                               ["https://ornek.com.tr/api", "Türkçe ğüşıöç", "emoji 🛡️"])
        d = DEX(veri)
        self.assertTrue(d.saglama_gecerli, d.uyarilar)
        self.assertEqual(d.uyarilar, [])
        self.assertEqual(sorted(d.sinif_adlari()), ["tr.a.Bir", "tr.a.Iki"])
        self.assertIn("Ljava/lang/Runtime;->exec", d.metotlar)
        self.assertIn("https://ornek.com.tr/api", d.dizeler)
        self.assertIn("emoji 🛡️", d.dizeler)  # BMP dışı karakter (vekil çifti) gidiş-dönüş
        self.assertEqual(mutf8_coz(b"\xc0\x80"), "\x00")

    def test_03_rsa_imza_ve_sertifika(self):
        anahtar = uretici.anahtar_al(1024, TOHUM)
        self.assertTrue(anahtar.dogrula(b"veri", anahtar.imzala(b"veri")))
        self.assertFalse(anahtar.dogrula(b"baska", anahtar.imzala(b"veri")))
        der, _ad, _seri = uretici.oz_imzali_sertifika(anahtar, [("C", "TR"), ("CN", "Eren Test")])
        s = Sertifika(der)
        self.assertEqual(s.sahip_cn, "Eren Test")
        self.assertTrue(s.kendinden_imzali)
        self.assertEqual((s.anahtar_turu, s.anahtar_boyu), ("RSA", 1024))
        self.assertEqual(s.imza_algoritmasi, "SHA256withRSA")
        # sertifikanın kendi imzası, açık anahtarla doğrulanabilmeli
        from alperdroid.bicimler.asn1 import oku
        parca = oku(der).cocuklar()
        self.assertTrue(anahtar.dogrula(parca[0].ham, parca[2].deger[1:]))

    def test_04_apk_v1_imza_yapisi(self):
        with zipfile.ZipFile(self.yol("temiz")) as zf:
            adlar = zf.namelist()
            self.assertIn("META-INF/MANIFEST.MF", adlar)
            sertler = pkcs7_sertifikalari(zf.read("META-INF/CERT.RSA"))
        self.assertEqual(len(sertler), 1)
        with APK(self.yol("temiz")) as a:
            self.assertEqual(a.imza.semalar, ["v1"])
            self.assertEqual(a.manifest.paket, "tr.alperdroid.notdefteri")
            self.assertEqual(a.uygulama_adi, "Not Defteri")
            self.assertEqual(len(a.dexler), 1)

    def test_05_bozuk_dosya_hatasi(self):
        bozuk = os.path.join(Ortak.klasor, "bozuk.apk")
        with open(bozuk, "wb") as f:
            f.write(b"bu bir apk degil")
        with self.assertRaises(APKHatasi):
            analiz_et(bozuk)
        manifestsiz = os.path.join(Ortak.klasor, "manifestsiz.apk")
        with zipfile.ZipFile(manifestsiz, "w") as zf:
            zf.writestr("classes.dex", b"x")
        with self.assertRaises(APKHatasi):
            APK(manifestsiz)
        with self.assertRaises(APKHatasi):
            APK(os.path.join(Ortak.klasor, "yok.apk"))


# ---------------------------------------------------------------------------
class TestTespitler(Ortak):
    def test_06_temiz_profil_guvenli(self):
        s = Ortak.sonuclar["temiz"]
        self.assertEqual(s.karar, "GÜVENLİ")
        self.assertGreaterEqual(s.puan["gizlilik"]["puan"], 90)
        self.assertGreaterEqual(s.puan["guvenlik"]["puan"], 90)
        self.assertEqual(s.puan["guvenlik"]["harf"], "AA")
        self.assertEqual(s.izleyiciler, [])
        self.assertEqual(s.sayim()["KRİTİK"] + s.sayim()["YÜKSEK"], 0)

    def test_07_casus_profil_stalkerware(self):
        s = Ortak.sonuclar["casus"]
        b = self.basliklar("casus")
        self.assertEqual(s.karar, "TEHLİKELİ")
        self.assertIn("Bilinen stalkerware: TheTruthSpy", b)
        self.assertIn("Debug sertifikasıyla imzalı", b)
        self.assertIn("Şüpheli sunucu altyapısı: Telegram Bot API", b)
        self.assertIn("Şüpheli sunucu altyapısı: Dinamik DNS (DuckDNS)", b)
        self.assertIn("Uygulama hata ayıklanabilir (debuggable=true)", b)
        self.assertTrue(any("Sistem uygulaması kılığı" in x for x in b))
        self.assertTrue(any(x.startswith("Kısa RSA anahtarı") for x in b))
        self.assertLess(s.puan["gizlilik"]["puan"], 45)
        self.assertEqual(s.puan["guvenlik"]["harf"], "FF")
        for y in ("erisilebilirlik", "cihaz_yoneticisi", "bildirim_dinleyici", "sms_alici", "acilista_baslama"):
            self.assertIn(y, s.bilgi["yetenekler"])

    def test_08_banka_trojani_ve_marka_taklidi(self):
        s = Ortak.sonuclar["banka"]
        b = self.basliklar("banka")
        self.assertEqual(s.karar, "TEHLİKELİ")
        self.assertTrue(any(x.startswith("Banka uygulamalarını hedefleyen overlay listesi") for x in b))
        self.assertTrue(any(x.startswith("Marka taklidi") for x in b))
        self.assertIn("Arama yönlendirme (USSD) kodları", b)
        self.assertIn("Çok yeni oluşturulmuş imza sertifikası", b)

    def test_09_reklamli_izleyiciler(self):
        s = Ortak.sonuclar["reklamli"]
        adlar = {t["ad"] for t in s.izleyiciler}
        for beklenen in ("Facebook Ads", "Google AdMob", "AppsFlyer", "Google Firebase Analytics"):
            self.assertIn(beklenen, adlar)
        self.assertGreaterEqual(len(adlar), 8)
        self.assertLess(s.puan["gizlilik"]["puan"], Ortak.sonuclar["temiz"].puan["gizlilik"]["puan"])
        self.assertNotEqual(s.karar, "TEHLİKELİ")
        self.assertTrue(any(x["tur"] == "Google API anahtarı" for x in s.sirlar))
        self.assertTrue(all("…" in x["deger_maskeli"] or "*" in x["deger_maskeli"] or len(x["deger_maskeli"]) < 39
                            for x in s.sirlar))

    def test_10_aosp_testkey_tespiti(self):
        with open(os.path.join(VERI, "aosp_testkey.x509.pem")) as f:
            der = uretici.pem_oku(f.read())
        yol = os.path.join(Ortak.klasor, "aosp.apk")
        uretici.ornek_apk("temiz", yol, sertifika_der=der)
        s = analiz_et(yol)
        self.assertTrue(any("AOSP test anahtarıyla imzalı (AOSP testkey)" == b.baslik for b in s.bulgular))
        self.assertEqual(s.sertifika["sertifikalar"][0]["sha256"],
                         "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc")

    def test_11_zip_hilesi_ve_imzasiz(self):
        yol = os.path.join(Ortak.klasor, "hile.apk")
        uretici.ornek_apk("temiz", yol, tohum=TOHUM, zip_hile=True)
        s = analiz_et(yol)
        self.assertIn("ZIP yapısında analiz-karşıtı hileler", [b.baslik for b in s.bulgular])
        self.assertEqual(s.bilgi["dex_sayisi"], 1)  # hileye rağmen DEX okunabilmeli
        yol2 = os.path.join(Ortak.klasor, "imzasiz.apk")
        uretici.ornek_apk("temiz", yol2, imzala=False)
        s2 = analiz_et(yol2)
        self.assertIn("APK imzasız", [b.baslik for b in s2.bulgular])

    def test_12_gomulu_dex(self):
        ek = {"assets/eklenti.bin": uretici.dex_yaz(["Lgizli/Yuk;"], [], ["http://gizli.duckdns.org/x"])}
        yol = os.path.join(Ortak.klasor, "gomulu.apk")
        uretici.ornek_apk("temiz", yol, tohum=TOHUM, ek_dosyalar=ek)
        s = analiz_et(yol)
        self.assertTrue(any(b.baslik.startswith("Gömülü ek kod/paket") for b in s.bulgular))
        self.assertEqual(s.bilgi["dex_sayisi"], 2)
        self.assertIn("gizli.duckdns.org", s.ag["alan_adlari"])


# ---------------------------------------------------------------------------
class TestPuanlama(unittest.TestCase):
    def test_13_puan_ve_harf_notu(self):
        self.assertEqual(harf_notu(100)[0], "AA")
        self.assertEqual(harf_notu(0)[0], "FF")
        s = AnalizSonucu("x.apk")
        s.puanla()
        self.assertEqual((s.puan["gizlilik"]["puan"], s.karar), (100, "GÜVENLİ"))
        # aynı kategoriden çok sayıda düşük bulgu tavana takılır
        for i in range(60):
            s.ekle("DÜŞÜK", "İzleyici %d" % i, kategori="izleyici", etki="gizlilik")
        s.puanla()
        self.assertGreaterEqual(s.puan["gizlilik"]["puan"], 70)
        s.ekle("KRİTİK", "Bilinen stalkerware: X", kategori="stalkerware", etki="ikisi", kimlik="sw:x")
        s.puanla()
        self.assertEqual(s.karar, "TEHLİKELİ")
        with self.assertRaises(ValueError):
            Bulgu("ÇOK-KÖTÜ", "x")


# ---------------------------------------------------------------------------
class _Dogrulayici(HTMLParser):
    BOS = {"meta", "br", "input", "circle", "img", "hr", "link"}

    def __init__(self):
        super().__init__()
        self.yigin, self.hatalar = [], []

    def handle_starttag(self, tag, attrs):
        if tag not in self.BOS:
            self.yigin.append(tag)

    def handle_endtag(self, tag):
        if tag in self.BOS:
            return
        if not self.yigin or self.yigin[-1] != tag:
            self.hatalar.append(tag)
        else:
            self.yigin.pop()


class TestRaporlar(Ortak):
    def test_14_json_html_md_sarif(self):
        s = Ortak.sonuclar["casus"]
        d = json.loads(rapor.icerik(s, "json"))
        self.assertEqual(d["karar"], "TEHLİKELİ")
        self.assertEqual(d["uygulama"]["paket"], "com.systemservice")
        self.assertTrue(d["sertifika"]["sertifikalar"][0]["gecerlilik_baslangic"].endswith("Z"))
        h = rapor.icerik(s, "html")
        self.assertTrue(h.startswith("<!DOCTYPE html>"))
        self.assertIn("TEHLİKELİ", h)
        self.assertNotIn("<script>alert", h)
        v = _Dogrulayici()
        v.feed(h)
        self.assertEqual((v.hatalar, v.yigin), ([], []))
        md = rapor.icerik(s, "md")
        self.assertIn("# 🛡️ AlperDroid Raporu: System Service", md)
        sarif = json.loads(rapor.icerik(s, "sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), len(s.bulgular))
        self.assertTrue(all(r["ruleIndex"] < len(run["tool"]["driver"]["rules"]) for r in run["results"]))
        self.assertIn("error", {r["level"] for r in run["results"]})

    def test_15_html_kacis(self):
        s = AnalizSonucu("<x>.apk")
        s.bilgi = {"ad": "<script>alert(1)</script>", "paket": "a\"b", "sha256": "0" * 64}
        s.ekle("YÜKSEK", "<img src=x onerror=alert(1)>", "a & b", kanit=["</div><b>"])
        s.puanla()
        h = rapor.analiz_html(s)
        self.assertNotIn("<script>alert(1)", h)
        self.assertNotIn("<img src=x", h)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h)

    def test_16_hepsini_yaz(self):
        klasor = tempfile.mkdtemp(prefix="alperdroid_rapor_")
        try:
            yollar = rapor.hepsini_yaz(Ortak.sonuclar["temiz"], klasor)
            self.assertEqual(len(yollar), 4)
            self.assertTrue(all(os.path.getsize(y) > 200 for y in yollar))
            self.assertTrue(os.path.basename(yollar[0]).startswith("tr.alperdroid.notdefteri_1.2.0"))
        finally:
            shutil.rmtree(klasor, ignore_errors=True)


# ---------------------------------------------------------------------------
class TestKarsilastirma(Ortak):
    def test_17_karsilastir(self):
        k = karsilastir(Ortak.sonuclar["temiz"], Ortak.sonuclar["reklamli"])
        self.assertFalse(k["ayni_paket"])
        self.assertFalse(k["ayni_imza"])
        self.assertGreaterEqual(len(k["izleyiciler"]["eklenen"]), 8)
        self.assertIn("android.permission.CAMERA", [i["ad"] for i in k["izinler"]["eklenen"]])
        self.assertLess(k["puan"]["gizlilik"]["fark"], 0)
        # aynı dosya: imza aynı, fark yok
        k2 = karsilastir(Ortak.sonuclar["casus"], Ortak.sonuclar["casus"])
        self.assertTrue(k2["ayni_imza"])
        self.assertEqual(k2["bulgular"]["eklenen"], [])
        self.assertTrue(any("bayt bayt AYNI" in y for y in k2["yorum"]))
        h = rapor.karsilastirma_icerik(k, "html")
        v = _Dogrulayici()
        v.feed(h)
        self.assertEqual(v.hatalar, [])
        self.assertIn("Karşılaştırma", rapor.karsilastirma_icerik(k, "md"))


# ---------------------------------------------------------------------------
class TestCihazVeVT(unittest.TestCase):
    def test_18_pm_cikti_ayristirma(self):
        cikti = ("package:/data/app/~~Q1w==/com.whatsapp-Zx9==/base.apk=com.whatsapp\n"
                 "package:/data/app/com.ornek.a=b-1/base.apk=com.ornek.ab\n"
                 "uyarı satırı\n"
                 "package:/system/app/Ayarlar/Ayarlar.apk=com.android.settings\n")
        p = cihaz.paket_listesini_coz(cikti)
        self.assertEqual(len(p), 3)
        self.assertIn(("com.ornek.ab", "/data/app/com.ornek.a=b-1/base.apk"), p)
        self.assertIn(("com.whatsapp", "/data/app/~~Q1w==/com.whatsapp-Zx9==/base.apk"), p)
        cihazlar = cihaz.adb_cihazlari("List of devices attached\nR58M123\tdevice\nEMU\tunauthorized\n\n")
        self.assertEqual(cihazlar, ["R58M123"])

    def test_19_virustotal_yanit_isleme(self):
        yanit = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 0, "undetected": 50},
            "popular_threat_classification": {"suggested_threat_label": "trojan.anubis/banker"},
            "last_analysis_results": {"ESET": {"category": "malicious", "result": "Android/Spy.Banker"},
                                      "X": {"category": "undetected", "result": None}},
            "names": ["guncelleme.apk"], "reputation": -50}}}
        vt = virustotal.yaniti_coz(yanit)
        self.assertEqual(vt["toplam"], 63)
        self.assertEqual(vt["motorlar"], ["ESET: Android/Spy.Banker"])
        s = AnalizSonucu("x.apk")
        s.puanla()
        virustotal.sonuca_ekle(s, vt)
        self.assertEqual(s.karar, "TEHLİKELİ")
        self.assertEqual(virustotal.sorgula("kisa", "anahtar")["bulundu"], False)
        self.assertIn("VT_API_KEY", virustotal.sorgula("a" * 64, "")["mesaj"])


# ---------------------------------------------------------------------------
class TestCLI(Ortak):
    def test_20_cli_komutlari(self):
        os.environ["NO_COLOR"] = "1"
        kod, cikti = sessiz(main, ["--renksiz", "analiz", self.yol("temiz")])
        self.assertEqual(kod, 0)
        self.assertIn("KARAR: GÜVENLİ", cikti)
        kod, cikti = sessiz(main, ["--renksiz", "analiz", self.yol("casus"), "--esik", "50", "-s"])
        self.assertEqual(kod, 3)
        kod, cikti = sessiz(main, ["--renksiz", "analiz", self.yol("temiz"), "--json", "-", "-s"])
        self.assertEqual(json.loads(cikti)["karar"], "GÜVENLİ")
        kod, cikti = sessiz(main, ["--renksiz", "analiz", self.yol("temiz"), self.yol("casus"), "--json", "-", "-s"])
        self.assertEqual([x["karar"] for x in json.loads(cikti)], ["GÜVENLİ", "TEHLİKELİ"])
        kod, cikti = sessiz(main, ["--renksiz", "karsilastir", self.yol("temiz"), self.yol("banka")])
        self.assertEqual(kod, 0)
        self.assertIn("KARŞILAŞTIRMA", cikti)
        kod, cikti = sessiz(main, ["--renksiz", "izin", "READ_SMS"])
        self.assertIn("SMS", cikti)
        kod, cikti = sessiz(main, ["--renksiz", "izleyiciler", "--ara", "appsflyer"])
        self.assertIn("AppsFlyer", cikti)
        kod, cikti = sessiz(main, ["--renksiz", "cihaz"])  # --onay olmadan reddetmeli
        self.assertEqual(kod, 1)
        kod, cikti = sessiz(main, ["--renksiz", "veritabani"])
        self.assertIn("Stalkerware ailesi", cikti)
        klasor = tempfile.mkdtemp(prefix="alperdroid_ornek_")
        try:
            kod, _ = sessiz(main, ["--renksiz", "ornek-apk", "casus", "-o", klasor, "--tohum", "7"])
            self.assertEqual(kod, 0)
            self.assertTrue(os.path.isfile(os.path.join(klasor, "alperdroid_ornek_casus.apk")))
        finally:
            shutil.rmtree(klasor, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
