# -*- coding: utf-8 -*-
"""Koyu temalı, tek dosyalık (dış bağımlılıksız) HTML raporları."""
from __future__ import annotations

import html as _html
import json

from .. import __version__
from ..cekirdek import SEVIYELER

SEVIYE_SINIF = {"KRİTİK": "krt", "YÜKSEK": "yks", "ORTA": "ort", "DÜŞÜK": "dsk", "BİLGİ": "blg"}
KARAR_SINIF = {"GÜVENLİ": "guvenli", "DİKKAT": "dikkat", "TEHLİKELİ": "tehlikeli"}

CSS = """
:root{--bg:#0b0f0c;--kart:#111814;--kart2:#16201a;--cizgi:#1f2d24;--yazi:#d7e5dc;--soluk:#7f9888;
--yesil:#39ff88;--yesil2:#1fbf62;--kirmizi:#ff4d5e;--turuncu:#ff9f43;--sari:#ffd84d;--mavi:#5ab0ff;--gri:#8a9a90}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--yazi);
font:15px/1.55 "JetBrains Mono","Fira Code",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
a{color:var(--yesil)}.kap{max-width:1180px;margin:0 auto;padding:24px 18px 60px}
header{border:1px solid var(--cizgi);background:linear-gradient(135deg,#0f1a13,#0b0f0c);border-radius:14px;padding:22px 24px;
position:relative;overflow:hidden}header:after{content:"";position:absolute;inset:0;pointer-events:none;
background:repeating-linear-gradient(0deg,rgba(57,255,136,.035) 0 1px,transparent 1px 3px)}
pre.afis{color:var(--yesil);margin:0 0 6px;font-size:11px;line-height:1.15;text-shadow:0 0 8px rgba(57,255,136,.45)}
h1{margin:6px 0 2px;font-size:24px}h2{font-size:17px;color:var(--yesil);margin:34px 0 12px;letter-spacing:.5px}
h2:before{content:"▍";color:var(--yesil2)}.soluk{color:var(--soluk)}.kucuk{font-size:12.5px}
.izgara{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(230px,1fr))}
.kart{background:var(--kart);border:1px solid var(--cizgi);border-radius:12px;padding:16px}
.karar{display:inline-block;padding:6px 14px;border-radius:8px;font-weight:700;letter-spacing:1px;margin-top:10px}
.karar.guvenli{background:rgba(57,255,136,.14);color:var(--yesil);border:1px solid var(--yesil2)}
.karar.dikkat{background:rgba(255,216,77,.12);color:var(--sari);border:1px solid #b89a2c}
.karar.tehlikeli{background:rgba(255,77,94,.15);color:var(--kirmizi);border:1px solid #b33544;
box-shadow:0 0 18px rgba(255,77,94,.25)}
.puan{display:flex;align-items:center;gap:16px}.puan svg{flex:none}.puan .harf{font-size:30px;font-weight:800}
.sayac{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.etk{padding:3px 10px;border-radius:20px;font-size:12.5px;
font-weight:700;border:1px solid transparent;cursor:pointer;user-select:none}
.etk.krt{background:#ff4d5e;color:#fff}.etk.yks{background:rgba(255,77,94,.16);color:#ff7a87;border-color:#7a2a33}
.etk.ort{background:rgba(255,159,67,.14);color:var(--turuncu);border-color:#6d4a22}
.etk.dsk{background:rgba(90,176,255,.12);color:var(--mavi);border-color:#24496b}
.etk.blg{background:rgba(138,154,144,.12);color:var(--gri);border-color:#3a463f}.etk.kapali{opacity:.3}
.bulgu{background:var(--kart);border:1px solid var(--cizgi);border-left:4px solid var(--gri);border-radius:10px;
padding:12px 16px;margin:10px 0}.bulgu.krt{border-left-color:#ff4d5e;background:#1a1113}.bulgu.yks{border-left-color:#ff7a87}
.bulgu.ort{border-left-color:var(--turuncu)}.bulgu.dsk{border-left-color:var(--mavi)}
.bulgu h3{margin:0 0 4px;font-size:15px}.bulgu p{margin:6px 0}.oneri{color:var(--yesil)}.oneri:before{content:"➜ "}
.kanit{margin:6px 0 0;padding:8px 10px;background:#0a0e0b;border-radius:6px;color:var(--soluk);font-size:12.5px;
overflow-x:auto;white-space:pre-wrap;word-break:break-all}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--cizgi);
vertical-align:top}th{color:var(--soluk);font-weight:600;background:var(--kart2);position:sticky;top:0}
td.risk{font-weight:800;text-align:center;width:48px}.r-y{color:var(--kirmizi)}.r-o{color:var(--turuncu)}.r-d{color:var(--mavi)}.r-g{color:var(--gri)}
.kaydir{max-height:520px;overflow:auto;border:1px solid var(--cizgi);border-radius:10px}
code,.mono{font-family:inherit;color:#b8f5cf;word-break:break-all}
details{background:var(--kart);border:1px solid var(--cizgi);border-radius:10px;padding:10px 14px;margin:10px 0}
summary{cursor:pointer;color:var(--yesil)}pre.xml{max-height:560px;overflow:auto;font-size:12px;color:#a9c7b4}
.rozet{display:inline-block;padding:1px 8px;margin:2px 4px 2px 0;border-radius:6px;background:var(--kart2);
border:1px solid var(--cizgi);font-size:12.5px}.arti{color:var(--kirmizi)}.eksi{color:var(--yesil)}
footer{margin-top:40px;color:var(--soluk);font-size:12.5px;text-align:center}
@media print{body{background:#fff;color:#000}.kart,.bulgu{break-inside:avoid}}
"""

AFIS = r"""    _    _                 ____            _     _
   / \  | |_ __   ___ _ __|  _ \ _ __ ___ (_) __| |
  / _ \ | | '_ \ / _ \ '__| | | | '__/ _ \| |/ _` |
 / ___ \| | |_) |  __/ |  | |_| | | | (_) | | (_| |
/_/   \_\_| .__/ \___|_|  |____/|_|  \___/|_|\__,_|
          |_|"""

JS = """
document.querySelectorAll('.etk[data-s]').forEach(function(e){e.addEventListener('click',function(){
e.classList.toggle('kapali');var s=e.dataset.s,k=e.classList.contains('kapali');
document.querySelectorAll('.bulgu.'+s).forEach(function(b){b.style.display=k?'none':''});});});
var ara=document.getElementById('ara');if(ara){ara.addEventListener('input',function(){var q=ara.value.toLowerCase();
document.querySelectorAll('.bulgu').forEach(function(b){b.style.display=b.textContent.toLowerCase().indexOf(q)>=0?'':'none'});});}
"""


def e(x):
    return _html.escape("" if x is None else str(x), quote=True)


def _halka(puan, harf, baslik):
    renk = "#39ff88" if puan >= 80 else ("#ffd84d" if puan >= 55 else "#ff4d5e")
    cevre = 2 * 3.14159 * 34
    dolu = cevre * puan / 100.0
    return ('<div class="kart puan"><svg width="92" height="92" viewBox="0 0 80 80">'
            '<circle cx="40" cy="40" r="34" fill="none" stroke="#1f2d24" stroke-width="8"/>'
            '<circle cx="40" cy="40" r="34" fill="none" stroke="%s" stroke-width="8" stroke-linecap="round" '
            'stroke-dasharray="%.1f %.1f" transform="rotate(-90 40 40)"/>'
            '<text x="40" y="46" text-anchor="middle" font-size="18" font-weight="700" fill="%s" '
            'font-family="monospace">%d</text></svg><div><div class="soluk">%s</div>'
            '<div class="harf" style="color:%s">%s</div><div class="soluk kucuk">/100</div></div></div>'
            % (renk, dolu, cevre, renk, puan, e(baslik), renk, e(harf)))


def _risk_sinif(r):
    return "r-y" if r >= 8 else ("r-o" if r >= 6 else ("r-d" if r >= 3 else "r-g"))


def _sayfa(baslik, govde):
    return ('<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>%s</title><style>%s</style></head><body><div class="kap">%s'
            '<footer>AlperDroid v%s · Eren Yılmaz (@YasuoBey32) · '
            '<a href="https://github.com/YasuoBey32/AlperDroid">github.com/YasuoBey32/AlperDroid</a><br>'
            'Statik analiz sonuçları bir göstergedir; kesin hüküm değildir. Yalnızca savunma ve eğitim amaçlıdır.'
            '</footer></div><script>%s</script></body></html>' % (e(baslik), CSS, govde, __version__, JS))


def analiz_html(sonuc) -> str:
    d = sonuc.sozluk()
    u = d["uygulama"]
    p = []
    p.append('<header><pre class="afis">%s</pre><div class="soluk">Android APK güvenlik &amp; gizlilik raporu</div>'
             '<h1>%s</h1><div class="mono">%s · v%s (kod %s)</div>'
             '<div class="karar %s">KARAR: %s</div> <span class="soluk">%s</span></header>'
             % (e(AFIS), e(u.get("ad")), e(u.get("paket")), e(u.get("surum_adi")), e(u.get("surum_kodu")),
                KARAR_SINIF.get(d["karar"], ""), e(d["karar"]), e(d["karar_nedeni"])))
    # Karne
    p.append('<h2>KARNE</h2><div class="izgara">')
    p.append(_halka(d["puan"]["gizlilik"]["puan"], d["puan"]["gizlilik"]["harf"], "Gizlilik"))
    p.append(_halka(d["puan"]["guvenlik"]["puan"], d["puan"]["guvenlik"]["harf"], "Güvenlik"))
    p.append('<div class="kart"><div class="soluk">Bulgu dağılımı</div><div class="sayac">%s</div>'
             '<div class="soluk kucuk" style="margin-top:10px">Etiketlere tıklayarak filtreleyin.</div></div>'
             % "".join('<span class="etk %s" data-s="%s">%s %d</span>' % (SEVIYE_SINIF[s], SEVIYE_SINIF[s], s,
                                                                         d["sayim"][s]) for s in SEVIYELER))
    p.append('<div class="kart"><div class="soluk">Özet</div><div>%d izin · %d izleyici<br>%d alan adı · %d sır'
             '<br>%d bileşen · %d sınıf</div></div></div>'
             % (len(d["izinler"]), len(d["izleyiciler"]), len(d["ag"].get("alan_adlari", [])), len(d["sirlar"]),
                u.get("bilesen_sayisi", 0), u.get("sinif_sayisi", 0)))
    # Uygulama bilgisi
    satirlar = [("Dosya", u.get("dosya_adi")), ("Boyut", "%s bayt" % "{:,}".format(u.get("boyut") or 0).replace(",", ".")),
                ("SHA-256", u.get("sha256")), ("SHA-1", u.get("sha1")), ("MD5", u.get("md5")),
                ("Min Android", "%s (API %s)" % (u.get("min_android"), u.get("min_sdk"))),
                ("Hedef Android", "%s (API %s)" % (u.get("hedef_android"), u.get("hedef_sdk"))),
                ("Uygulama sınıfı", u.get("uygulama_sinifi")), ("İmza şemaları", ", ".join(u.get("imza_semalari") or [])),
                ("Yerel mimariler", ", ".join(u.get("yerel_mimariler") or []) or "—"),
                ("Çerçeveler", ", ".join(u.get("cerceveler") or []) or "—"),
                ("Yetenekler", ", ".join(u.get("yetenekler") or []) or "—"),
                ("VirusTotal", '<a href="%s">%s</a>' % (e(u.get("virustotal")), "hash ile ara"))]
    p.append('<h2>UYGULAMA</h2><div class="kart"><table>%s</table></div>' % "".join(
        '<tr><th style="width:190px">%s</th><td class="mono">%s</td></tr>' % (e(k), v if k == "VirusTotal" else e(v))
        for k, v in satirlar))
    vt = u.get("virustotal_sonuc")
    if vt:
        if vt.get("bulundu"):
            st = vt.get("istatistik", {})
            p.append('<div class="kart"><b>VirusTotal:</b> <span class="%s">%d/%d motor zararlı</span> %s</div>'
                     % ("arti" if st.get("malicious") else "eksi", st.get("malicious", 0), vt.get("toplam", 0),
                        e(vt.get("etiket") or "")))
        else:
            p.append('<div class="kart soluk">VirusTotal: %s</div>' % e(vt.get("mesaj")))
    # Bulgular
    p.append('<h2>BULGULAR (%d)</h2><input id="ara" placeholder="Bulgularda ara…" style="width:100%%;padding:9px 12px;'
             'background:#0a0e0b;border:1px solid #1f2d24;border-radius:8px;color:#d7e5dc;font:inherit">'
             % len(d["bulgular"]))
    if not d["bulgular"]:
        p.append('<div class="kart eksi">✔ Hiçbir bulgu yok.</div>')
    for b in d["bulgular"]:
        s = SEVIYE_SINIF[b["seviye"]]
        p.append('<div class="bulgu %s"><h3><span class="etk %s">%s</span> %s</h3><p>%s</p>%s%s</div>'
                 % (s, s, e(b["seviye"]), e(b["baslik"]), e(b["aciklama"]),
                    ('<p class="oneri">%s</p>' % e(b["oneri"])) if b["oneri"] else "",
                    ('<div class="kanit">%s</div>' % e("\n".join(str(k) for k in b["kanit"][:12]))) if b["kanit"] else ""))
    # İzinler
    p.append('<h2>İZİNLER (%d)</h2><div class="kaydir"><table><tr><th>Risk</th><th>İzin</th><th>Koruma</th>'
             '<th>Kategori</th><th>Açıklama</th></tr>' % len(d["izinler"]))
    for i in d["izinler"]:
        p.append('<tr><td class="risk %s">%s</td><td><b>%s</b><br><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>'
                 % (_risk_sinif(i.get("risk", 0)), i.get("risk", 0), e(i.get("baslik")), e(i["ad"]),
                    e(i.get("koruma_tr") or i.get("koruma")), e(i.get("kategori")), e(i.get("aciklama"))))
    p.append('</table></div>')
    # İzleyiciler
    p.append('<h2>İZLEYİCİLER (%d)</h2>' % len(d["izleyiciler"]))
    if d["izleyiciler"]:
        p.append('<div class="kaydir"><table><tr><th>İzleyici</th><th>Kategori</th><th>Eşleşen sınıf</th></tr>%s'
                 '</table></div>' % "".join('<tr><td><a href="%s">%s</a></td><td>%s</td><td><code>%s</code></td></tr>'
                                            % (e(t.get("web")), e(t["ad"]), e(", ".join(t["kategoriler"])),
                                               e(t.get("eslesen"))) for t in d["izleyiciler"]))
    else:
        p.append('<div class="kart eksi">✔ Bilinen izleyici SDK bulunmadı (%s).</div>' % "Exodus yöntemi")
    # Ağ
    ag = d["ag"]
    p.append('<h2>AĞ</h2><div class="izgara"><div class="kart"><div class="soluk">Alan adları (%d)</div>%s</div>'
             '<div class="kart"><div class="soluk">Şifresiz HTTP adresleri (%d)</div>%s</div></div>'
             % (len(ag.get("alan_adlari", [])), "".join('<span class="rozet">%s</span>' % e(a) for a in
                                                        ag.get("alan_adlari", [])[:300]) or "—",
                len(ag.get("acik_url", [])), "<br>".join('<code>%s</code>' % e(x) for x in ag.get("acik_url", [])[:60]) or "—"))
    if ag.get("ip") or ag.get("eposta"):
        p.append('<div class="kart"><div class="soluk">IP adresleri / e-postalar</div>%s %s</div>' % (
            "".join('<span class="rozet">%s</span>' % e(x.get("ip") if isinstance(x, dict) else x) for x in ag.get("ip", [])),
            "".join('<span class="rozet">%s</span>' % e(x) for x in ag.get("eposta", []))))
    if d["sirlar"]:
        p.append('<h2>GÖMÜLÜ SIRLAR (%d)</h2><div class="kaydir"><table><tr><th>Seviye</th><th>Tür</th><th>Değer (maskeli)</th>'
                 '<th>Kaynak</th></tr>%s</table></div>' % (len(d["sirlar"]), "".join(
                     '<tr><td><span class="etk %s">%s</span></td><td>%s</td><td><code>%s</code></td><td class="soluk">%s</td></tr>'
                     % (SEVIYE_SINIF.get(s.get("seviye"), "blg"), e(s.get("seviye")), e(s.get("tur")),
                        e(s.get("deger_maskeli")), e(s.get("kaynak"))) for s in d["sirlar"])))
    # Sertifika
    p.append('<h2>İMZA &amp; SERTİFİKA</h2>')
    for c in d["sertifika"].get("sertifikalar", []):
        p.append('<div class="kart"><table>%s</table></div>' % "".join(
            '<tr><th style="width:190px">%s</th><td class="mono">%s</td></tr>' % (e(k), e(v)) for k, v in (
                ("Sahip", c.get("sahip")), ("Yayıncı", c.get("yayinci")), ("Algoritma", c.get("imza_algoritmasi")),
                ("Anahtar", c.get("anahtar")), ("Geçerlilik", "%s → %s" % (c.get("gecerlilik_baslangic"),
                                                                          c.get("gecerlilik_bitis"))),
                ("SHA-256", c.get("sha256")), ("SHA-1", c.get("sha1")), ("Seri no", c.get("seri_no")),
                ("Öz-imzalı", "evet" if c.get("kendinden_imzali") else "hayır"))))
    if not d["sertifika"].get("sertifikalar"):
        p.append('<div class="kart arti">İmza sertifikası bulunamadı.</div>')
    # Bileşenler
    bl = d.get("bilesenler") or {}
    if bl:
        p.append('<h2>BİLEŞENLER (%s)</h2><div class="kart">%s' % (e(bl.get("toplam")), "".join(
            '<span class="rozet">%s: %s</span>' % (e(k), e(v)) for k, v in (bl.get("tur_sayilari") or {}).items())))
        acik = bl.get("disa_acik_korumasiz") or {}
        if acik:
            p.append('<div class="soluk" style="margin-top:10px">Dışa açık ve izinle korunmayan:</div>')
            for tur, adlar in acik.items():
                p.append('<div><b>%s</b>: %s</div>' % (e(tur), " ".join('<code>%s</code>' % e(a) for a in adlar[:40])))
        p.append('</div>')
    if d["uyarilar"]:
        p.append('<h2>AYRIŞTIRMA UYARILARI</h2><div class="kart kucuk soluk">%s</div>'
                 % "<br>".join(e(x) for x in d["uyarilar"][:80]))
    mx = getattr(sonuc, "manifest_xml", None)
    if mx:
        p.append('<details><summary>Çözülmüş AndroidManifest.xml (%d satır)</summary><pre class="xml">%s</pre></details>'
                 % (mx.count("\n"), e(mx[:400000])))
    p.append('<details><summary>Ham JSON</summary><pre class="xml">%s</pre></details>'
             % e(json.dumps({"puan": d["puan"], "sayim": d["sayim"], "karar": d["karar"]}, ensure_ascii=False, indent=2)))
    p.append('<div class="soluk kucuk" style="margin-top:20px">Analiz tarihi: %s · süre: %.2f sn</div>'
             % (e(d["tarih"]), d["sure_sn"]))
    return _sayfa("AlperDroid · %s" % (u.get("ad") or u.get("paket")), "".join(p))


def karsilastirma_html(k) -> str:
    p = []
    a1, a2 = k["apk1"], k["apk2"]
    p.append('<header><pre class="afis">%s</pre><div class="soluk">APK karşılaştırma raporu</div>'
             '<h1>%s ↔ %s</h1><div class="mono">[1] %s · %s<br>[2] %s · %s</div></header>'
             % (e(AFIS), e(a1["ad"]), e(a2["ad"]), e(a1["dosya"]), e(a1["sha256"]), e(a2["dosya"]), e(a2["sha256"])))
    p.append('<h2>ÖZET</h2><div class="kart">%s</div>' % "".join(
        '<p class="%s">• %s</p>' % ("arti" if ("FARKLI" in y or "ciddi" in y) else "", e(y)) for y in k["yorum"]))
    p.append('<h2>PUANLAR</h2><div class="izgara">')
    for alan, ad in (("gizlilik", "Gizlilik"), ("guvenlik", "Güvenlik")):
        x = k["puan"][alan]
        p.append('<div class="kart"><div class="soluk">%s</div><div style="font-size:26px;font-weight:800">%d %s → %d %s'
                 '</div><div class="%s">%+d</div></div>' % (e(ad), x["1"], e(x["harf1"]), x["2"], e(x["harf2"]),
                                                          "eksi" if x["fark"] >= 0 else "arti", x["fark"]))
    for n, a in (("1", a1), ("2", a2)):
        p.append('<div class="kart"><div class="soluk">[%s] karar</div><div class="karar %s">%s</div></div>'
                 % (n, KARAR_SINIF.get(a["karar"], ""), e(a["karar"])))
    p.append('</div><h2>İMZA</h2><div class="izgara">')
    for n in ("1", "2"):
        p.append('<div class="kart"><div class="soluk">[%s] %s</div>%s</div>' % (
            n, e(", ".join(k["imza_semalari"][int(n) - 1] or [])), "".join(
                '<div><b>%s</b><br><code>%s</code></div>' % (e(c["sahip"]), e(c["sha256"])) for c in k["imza" + n]) or "—"))
    p.append('</div><h2>SAYILAR</h2><div class="kart"><table><tr><th>Ölçü</th><th>[1]</th><th>[2]</th><th>Fark</th></tr>%s'
             '</table></div>' % "".join('<tr><td>%s</td><td>%s</td><td>%s</td><td class="%s">%+d</td></tr>'
                                        % (e(v["ad"]), v["1"], v["2"], "arti" if v["fark"] > 0 else ("eksi" if v["fark"] < 0 else ""),
                                           v["fark"]) for v in k["sayilar"].values()))
    for baslik, anahtar in (("İZİNLER", "izinler"), ("İZLEYİCİLER", "izleyiciler")):
        x = k[anahtar]
        p.append('<h2>%s (+%d / -%d)</h2><div class="kart">%s%s%s</div>' % (
            baslik, len(x["eklenen"]), len(x["kaldirilan"]),
            "".join('<div class="arti">+ %s</div>' % e(i["ad"]) for i in x["eklenen"]),
            "".join('<div class="eksi">- %s</div>' % e(i["ad"]) for i in x["kaldirilan"]),
            "" if (x["eklenen"] or x["kaldirilan"]) else '<span class="soluk">Fark yok.</span>'))
    p.append('<h2>BULGU FARKI</h2>')
    for etiket, anahtar, sinif in (("Yalnız [2]'de", "eklenen", "arti"), ("Yalnız [1]'de", "kaldirilan", "eksi")):
        p.append('<div class="soluk">%s (%d)</div>' % (etiket, len(k["bulgular"][anahtar])))
        for b in k["bulgular"][anahtar]:
            s = SEVIYE_SINIF[b["seviye"]]
            p.append('<div class="bulgu %s"><h3><span class="etk %s">%s</span> %s</h3><p>%s</p></div>'
                     % (s, s, e(b["seviye"]), e(b["baslik"]), e(b["aciklama"])))
    x = k["alan_adlari"]
    p.append('<h2>ALAN ADLARI (+%d / -%d)</h2><div class="kart">%s%s</div>' % (
        len(x["eklenen"]), len(x["kaldirilan"]), "".join('<div class="arti">+ %s</div>' % e(a) for a in x["eklenen"]),
        "".join('<div class="eksi">- %s</div>' % e(a) for a in x["kaldirilan"]) or ""))
    return _sayfa("AlperDroid karşılaştırma · %s ↔ %s" % (a1["dosya"], a2["dosya"]), "".join(p))
