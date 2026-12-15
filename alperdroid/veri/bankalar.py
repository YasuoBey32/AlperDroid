# -*- coding: utf-8 -*-
"""Bankacılık trojanlarının hedef aldığı (overlay listelerinde görülen) uygulamalar.

Bankacılık trojanları (Anatsa, Cerberus, Hydra, Ermac, Hook, BRATA, Octo...) içlerinde
"hedef listesi" taşır: hangi banka uygulaması açılırsa üstüne hangi sahte giriş
ekranını (overlay/inject) koyacağını bilmek için paket adlarını saklarlar. Sıradan
bir uygulamanın kodunda onlarca banka paket adının geçmesi bu yüzden kırmızı bayraktır.

Aşağıdaki paket adlarının her biri Google Play'de doğrulanmıştır (Aralık 2026).
"""

TURK_BANKALARI = {
    "com.ziraat.ziraatmobil": "Ziraat Mobil",
    "com.bankkart.mobil": "Bankkart Mobil (Ziraat)",
    "com.ziraatkatilim.mobilebanking": "Ziraat Katılım",
    "com.garanti.cepsubesi": "Garanti BBVA Mobil",
    "com.akbank.android.apps.akbank_direkt": "Akbank",
    "com.ykb.android": "Yapı Kredi Mobil",
    "com.pozitron.iscep": "İşCep (İş Bankası)",
    "com.vakifbank.mobile": "VakıfBank Mobil",
    "com.vakifkatilim.mobil": "Vakıf Katılım Mobil",
    "com.tmobtech.halkbank": "Halkbank Mobil",
    "com.halkbank.parafmobil": "Paraf Mobil (Halkbank)",
    "com.finansbank.mobile.cepsube": "QNB Mobil",
    "com.enparabank.retail": "Enpara Bank Cep Şube",
    "finansbank.enpara": "Enpara.com Cep Şubesi (eski)",
    "com.denizbank.mobildeniz": "MobilDeniz (DenizBank)",
    "com.teb": "CEPTETEB",
    "com.ingbanktr.ingmobil": "ING Mobil",
    "com.kuveytturk.mobil": "Kuveyt Türk",
    "com.albarakaapp": "Albaraka Mobil",
    "com.tfkb": "Türkiye Finans Mobil",
    "com.emlakbank.mobil": "Emlak Katılım",
    "com.anadolubank.android": "Anadolubank Mobil",
    "com.magiclick.odeabank": "Odea Mobil",
    "com.fibabanka.Fibabanka.mobile": "Fibabanka",
    "tr.com.hsbc.hsbcturkey": "HSBC Türkiye",
    "com.aktifbank.nkolay": "N Kolay (Aktif Bank)",
}

ODEME_VE_KRIPTO = {
    "com.mobillium.papara": "Papara",
    "com.ininal.wallet": "ininal",
    "com.turkcell.paycell": "Paycell",
    "com.btcturk.pro": "BtcTurk Pro",
    "com.paribu.app": "Paribu",
    "com.binance.dev": "Binance",
    "com.coinbase.android": "Coinbase",
    "com.wallet.crypto.trustapp": "Trust Wallet",
    "io.metamask": "MetaMask",
    "com.paypal.android.p2pmobile": "PayPal",
}

DIGER_HASSAS = {
    "tr.gov.turkiye.edevlet.kapisi": "e-Devlet Kapısı",
    "com.google.android.apps.authenticator2": "Google Authenticator",
    "com.whatsapp": "WhatsApp",
    "trendyol.com": "Trendyol",
    "com.pozitron.hepsiburada": "Hepsiburada",
    "com.getir": "Getir",
}

HEDEF_UYGULAMALAR = {}
HEDEF_UYGULAMALAR.update(TURK_BANKALARI)
HEDEF_UYGULAMALAR.update(ODEME_VE_KRIPTO)
HEDEF_UYGULAMALAR.update(DIGER_HASSAS)
