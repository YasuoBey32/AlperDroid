# -*- coding: utf-8 -*-
"""Analiz modüllerinin paylaştığı bağlam: APK'dan bir kez çıkarılan ortak veriler."""
from __future__ import annotations

ERISILEBILIRLIK_EYLEMI = "android.accessibilityservice.AccessibilityService"
CIHAZ_YONETICISI_EYLEMI = "android.app.action.DEVICE_ADMIN_ENABLED"
BILDIRIM_DINLEYICI_EYLEMI = "android.service.notification.NotificationListenerService"


class Baglam:
    def __init__(self, apk):
        self.apk = apk
        self.manifest = apk.manifest
        self.izinler = set(apk.manifest.izinler)
        self.dizeler = apk.dizeler
        self._blob = None
        self._kaynak_dizeleri = None
        self.yetenekler = self._yetenekler()
        self.api_eslesmeleri = {}   # etiket -> [metot]
        self.notlar = {}            # modüller arası paylaşım (ör. izleyici sayısı)

    # ------------------------------------------------------------------
    @property
    def blob(self) -> str:
        """Tüm DEX dizelerinin küçük harfli, satır ayrılmış birleşimi (hızlı alt dize arama)."""
        if self._blob is None:
            self._blob = "\n".join(self.dizeler).lower()
        return self._blob

    def dize_var(self, alt: str) -> bool:
        return alt.lower() in self.blob

    def dize_bul(self, alt: str, azami: int = 3):
        """Alt dizeyi içeren orijinal dizelerden en fazla 'azami' tanesini döndürür."""
        alt_k = alt.lower()
        blob = self.blob
        sonuc = []
        i = blob.find(alt_k)
        while i >= 0 and len(sonuc) < azami:
            bas = blob.rfind("\n", 0, i) + 1
            son = blob.find("\n", i)
            if son < 0:
                son = len(blob)
            parca = blob[bas:son]
            if len(parca) > 160:
                p = max(0, i - bas - 40)
                parca = ("…" if p else "") + parca[p:p + 120] + "…"
            if parca not in sonuc:
                sonuc.append(parca)
            i = blob.find(alt_k, son)
        return sonuc

    @property
    def kaynak_dizeleri(self):
        if self._kaynak_dizeleri is None:
            self._kaynak_dizeleri = self.apk.kaynak_dizeleri()
        return self._kaynak_dizeleri

    # ------------------------------------------------------------------
    def _yetenekler(self):
        """Manifestten çıkarılan 'özel güç' yetenekleri."""
        y = set()
        m = self.manifest
        for b in m.bilesenler:
            eylemler = set(b.eylemler)
            if b.izin == "android.permission.BIND_ACCESSIBILITY_SERVICE" or ERISILEBILIRLIK_EYLEMI in eylemler:
                y.add("erisilebilirlik")
            if b.izin == "android.permission.BIND_DEVICE_ADMIN" or CIHAZ_YONETICISI_EYLEMI in eylemler:
                y.add("cihaz_yoneticisi")
            if b.izin == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" or BILDIRIM_DINLEYICI_EYLEMI in eylemler:
                y.add("bildirim_dinleyici")
            if b.izin == "android.permission.BIND_INPUT_METHOD" or "android.view.InputMethod" in eylemler:
                y.add("klavye")
            if b.izin == "android.permission.BIND_VPN_SERVICE" or "android.net.VpnService" in eylemler:
                y.add("vpn")
            if b.izin == "android.permission.BIND_AUTOFILL_SERVICE":
                y.add("otomatik_doldurma")
            if b.izin == "android.permission.BIND_NFC_SERVICE" or "android.nfc.cardemulation.action.HOST_APDU_SERVICE" in eylemler:
                y.add("nfc_hce")
            if "android.provider.Telephony.SMS_RECEIVED" in eylemler or "android.provider.Telephony.SMS_DELIVER" in eylemler:
                y.add("sms_alici")
            if "android.intent.action.BOOT_COMPLETED" in eylemler or "android.intent.action.QUICKBOOT_POWERON" in eylemler:
                y.add("acilista_baslama")
            if "android.intent.action.NEW_OUTGOING_CALL" in eylemler or "android.intent.action.PHONE_STATE" in eylemler:
                y.add("arama_dinleyici")
            if "android.intent.action.PACKAGE_ADDED" in eylemler or "android.intent.action.PACKAGE_REPLACED" in eylemler:
                y.add("paket_izleme")
            if "android.intent.action.USER_PRESENT" in eylemler or "android.intent.action.SCREEN_ON" in eylemler:
                y.add("ekran_acilis_dinleme")
        if "android.permission.SYSTEM_ALERT_WINDOW" in self.izinler:
            y.add("overlay")
        if "android.permission.INTERNET" in self.izinler:
            y.add("internet")
        if self.izinler & {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"}:
            y.add("sms_okuma")
        if "android.permission.SEND_SMS" in self.izinler:
            y.add("sms_gonderme")
        if self.izinler & {"android.permission.QUERY_ALL_PACKAGES"}:
            y.add("tum_paketler")
        return y
