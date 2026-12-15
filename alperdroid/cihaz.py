# -*- coding: utf-8 -*-
"""Cihazdaki yüklü uygulamaları toplu tarama.

İki çalışma kipi:
  * Termux (telefonun kendisinde): `pm list packages -f -3` ile üçüncü taraf uygulamalar ve
    APK yolları alınır; /data/app/.../base.apk dosyaları herkese okunabilir olduğundan root
    gerekmeden kopyalanır.
  * ADB (bilgisayardan, USB hata ayıklama açık): `adb shell pm list packages -f -3` ve
    `adb pull` kullanılır.

YASAL: Yalnızca SAHİBİ OLDUĞUNUZ veya açık yazılı izin aldığınız cihazlarda kullanın.
Komut --onay bayrağı olmadan çalışmaz.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

YASAL_UYARI = ("Bu komut bağlı cihazdaki uygulama listesini okur ve APK dosyalarını kopyalar. Yalnızca KENDİ "
               "cihazınızda veya sahibinden açık izin aldığınız cihazlarda kullanın. Başkasının telefonunu izinsiz "
               "incelemek TCK 243-245 ve KVKK kapsamında suçtur.")


class CihazHatasi(Exception):
    pass


def termux_mu() -> bool:
    return "com.termux" in os.environ.get("PREFIX", "") or os.path.isdir("/data/data/com.termux/files/usr")


def kip_sec(adb_zorla: bool = False) -> str:
    """'termux' | 'adb'. Uygun kip yoksa CihazHatasi."""
    if not adb_zorla and termux_mu() and shutil.which("pm"):
        return "termux"
    if shutil.which("adb"):
        return "adb"
    if termux_mu():
        raise CihazHatasi("Termux'ta 'pm' komutu bulunamadı.")
    raise CihazHatasi("adb bulunamadı. Kurulum: Debian/Kali 'sudo apt install adb', macOS 'brew install "
                      "android-platform-tools', Termux 'pkg install android-tools'.")


def _calistir(komut, zaman_asimi=120):
    try:
        c = subprocess.run(komut, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=zaman_asimi)
    except (OSError, subprocess.TimeoutExpired) as h:
        raise CihazHatasi("%s çalıştırılamadı: %s" % (komut[0], h))
    if c.returncode != 0:
        raise CihazHatasi("%s hata verdi: %s" % (" ".join(komut[:4]),
                                                 c.stderr.decode("utf-8", "replace").strip()[:300]))
    return c.stdout.decode("utf-8", "replace")


def paket_listesini_coz(cikti: str):
    """`pm list packages -f` çıktısını [(paket, apk_yolu)] listesine çevirir.

    Örnek satır: package:/data/app/~~Ab==/com.ornek-Cd==/base.apk=com.ornek
    Yol '=' içerebildiği için son '=' işaretinden bölünür.
    """
    sonuc = []
    for satir in cikti.splitlines():
        satir = satir.strip()
        if not satir.startswith("package:"):
            continue
        govde = satir[len("package:"):]
        yol, ayrac, paket = govde.rpartition("=")
        if not ayrac or not yol or not paket:
            continue
        sonuc.append((paket.strip(), yol.strip()))
    return sorted(set(sonuc))


def adb_cihazlari(cikti: str):
    """`adb devices` çıktısından yetkili cihaz seri numaraları."""
    cihazlar = []
    for satir in cikti.splitlines()[1:]:
        parca = satir.split()
        if len(parca) >= 2 and parca[1] == "device":
            cihazlar.append(parca[0])
    return cihazlar


def paketleri_listele(kip: str, sistem: bool = False, seri: str = None):
    bayrak = ["-f"] if sistem else ["-f", "-3"]
    if kip == "termux":
        return paket_listesini_coz(_calistir(["pm", "list", "packages"] + bayrak))
    on = ["adb"] + (["-s", seri] if seri else [])
    cihazlar = adb_cihazlari(_calistir(["adb", "devices"]))
    if not cihazlar:
        raise CihazHatasi("Yetkili ADB cihazı yok. USB hata ayıklamayı açıp telefondaki izni onaylayın.")
    if len(cihazlar) > 1 and not seri:
        raise CihazHatasi("Birden fazla cihaz bağlı (%s); --seri ile birini seçin." % ", ".join(cihazlar))
    return paket_listesini_coz(_calistir(on + ["shell", "pm", "list", "packages"] + bayrak))


def apk_al(kip: str, uzak_yol: str, hedef: str, seri: str = None) -> str:
    if kip == "termux":
        try:
            shutil.copyfile(uzak_yol, hedef)
        except OSError as h:
            raise CihazHatasi("APK kopyalanamadı (%s): %s" % (uzak_yol, h))
    else:
        _calistir(["adb"] + (["-s", seri] if seri else []) + ["pull", uzak_yol, hedef], zaman_asimi=600)
    if not os.path.isfile(hedef):
        raise CihazHatasi("APK alınamadı: %s" % uzak_yol)
    return hedef


def tara(kip: str, analiz_fn, filtre: str = None, azami: int = None, sistem: bool = False, seri: str = None,
         klasor: str = None, sakla: bool = False, ilerleme=None):
    """Cihazdaki uygulamaları çekip analiz_fn(yol) ile analiz eder.

    Dönüş: (sonuclar, hatalar). APK'lar varsayılan olarak geçici klasöre alınır ve silinir;
    sakla=True ise klasor içinde tutulur.
    """
    paketler = paketleri_listele(kip, sistem=sistem, seri=seri)
    if filtre:
        f = filtre.lower()
        paketler = [p for p in paketler if f in p[0].lower()]
    if azami:
        paketler = paketler[:azami]
    gecici = tempfile.mkdtemp(prefix="alperdroid_")
    hedef_klasor = klasor if (sakla and klasor) else gecici
    os.makedirs(hedef_klasor, exist_ok=True)
    sonuclar, hatalar = [], []
    try:
        for i, (paket, yol) in enumerate(paketler, 1):
            if ilerleme:
                ilerleme(i, len(paketler), paket)
            hedef = os.path.join(hedef_klasor, paket + ".apk")
            try:
                apk_al(kip, yol, hedef, seri=seri)
                sonuclar.append(analiz_fn(hedef))
            except Exception as h:  # tek uygulamanın hatası taramayı durdurmasın
                hatalar.append((paket, str(h)))
            finally:
                if not sakla and os.path.exists(hedef):
                    os.remove(hedef)
    finally:
        shutil.rmtree(gecici, ignore_errors=True)
    return sonuclar, hatalar
