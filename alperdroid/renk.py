# -*- coding: utf-8 -*-
"""Terminal renkleri ve ASCII afiş. NO_COLOR ortam değişkenine ve TTY durumuna saygı duyar."""
from __future__ import annotations

import os
import sys

from . import __version__

_ACIK = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
if os.name == "nt" and _ACIK:
    os.system("")  # Windows 10+ ANSI desteğini etkinleştir


def renk_ac(durum: bool):
    global _ACIK
    _ACIK = durum


def _r(kod):
    def f(metin):
        return "\033[%sm%s\033[0m" % (kod, metin) if _ACIK else str(metin)
    return f


yesil = _r("92")
koyu_yesil = _r("32")
kirmizi = _r("91")
sari = _r("93")
mavi = _r("94")
mor = _r("95")
camgobegi = _r("96")
gri = _r("90")
kalin = _r("1")
beyaz = _r("97")

SEVIYE_RENK = {"KRİTİK": _r("1;97;41"), "YÜKSEK": _r("1;91"), "ORTA": _r("93"), "DÜŞÜK": _r("94"), "BİLGİ": _r("90")}
SEVIYE_SIMGE = {"KRİTİK": "☠", "YÜKSEK": "✖", "ORTA": "▲", "DÜŞÜK": "●", "BİLGİ": "·"}
KARAR_RENK = {"GÜVENLİ": _r("1;30;102"), "DİKKAT": _r("1;30;103"), "TEHLİKELİ": _r("1;97;41")}

AFIS = r"""
    _    _                 ____            _     _
   / \  | |_ __   ___ _ __|  _ \ _ __ ___ (_) __| |
  / _ \ | | '_ \ / _ \ '__| | | | '__/ _ \| |/ _` |
 / ___ \| | |_) |  __/ |  | |_| | | | (_) | | (_| |
/_/   \_\_| .__/ \___|_|  |____/|_|  \___/|_|\__,_|
          |_|
"""


def afis():
    satirlar = [yesil(s) for s in AFIS.strip("\n").splitlines()]
    alt = gri("  Android APK güvenlik & gizlilik analizörü  ·  v%s  ·  Eren Yılmaz (@YasuoBey32)" % __version__)
    soru = koyu_yesil("  \"Bu uygulama casus mu, beni takip ediyor mu?\"")
    return "\n".join(satirlar + [alt, soru, ""])


def cubuk(puan: int, genislik: int = 20) -> str:
    dolu = int(round(puan / 100 * genislik))
    renkf = yesil if puan >= 80 else (sari if puan >= 55 else kirmizi)
    return renkf("█" * dolu) + gri("░" * (genislik - dolu))


def bilgi(m):
    print(camgobegi("[*] ") + str(m))


def basari(m):
    print(yesil("[✔] ") + str(m))


def uyari(m):
    print(sari("[!] ") + str(m))


def hata(m):
    print(kirmizi("[✖] ") + str(m), file=sys.stderr)
