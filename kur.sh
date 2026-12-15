#!/usr/bin/env bash
# AlperDroid kurulum betiği: Termux, Debian/Ubuntu/Kali, Arch, Fedora, macOS
# Kullanım: bash kur.sh
set -e
YESIL="\033[92m"; KIRMIZI="\033[91m"; SARI="\033[93m"; SIFIR="\033[0m"
bilgi(){ printf "${YESIL}[*]${SIFIR} %s\n" "$1"; }
uyari(){ printf "${SARI}[!]${SIFIR} %s\n" "$1"; }
hata(){ printf "${KIRMIZI}[✖]${SIFIR} %s\n" "$1"; exit 1; }

cat <<'AFIS'
    _    _                 ____            _     _
   / \  | |_ __   ___ _ __|  _ \ _ __ ___ (_) __| |
  / _ \ | | '_ \ / _ \ '__| | | | '__/ _ \| |/ _` |
 / ___ \| | |_) |  __/ |  | |_| | | | (_) | | (_| |
/_/   \_\_| .__/ \___|_|  |____/|_|  \___/|_|\__,_|
          |_|          kurulum · Eren Yılmaz (@YasuoBey32)
AFIS

DIZIN="$(cd "$(dirname "$0")" && pwd)"
SUDO=""
if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi

python_kur(){
  if [ -n "$PREFIX" ] && echo "$PREFIX" | grep -q "com.termux"; then
    bilgi "Termux algılandı"
    pkg update -y && pkg install -y python
    uyari "Telefon taraması için: pkg install android-tools (ADB) gerekmez; Termux'ta 'pm' doğrudan kullanılır."
  elif command -v apt-get >/dev/null 2>&1; then
    bilgi "Debian/Ubuntu/Kali algılandı"
    $SUDO apt-get update -y && $SUDO apt-get install -y python3 python3-pip python3-venv
    uyari "ADB ile tarama için: $SUDO apt-get install -y adb"
  elif command -v pacman >/dev/null 2>&1; then
    bilgi "Arch algılandı"
    $SUDO pacman -Sy --noconfirm python python-pip
    uyari "ADB için: $SUDO pacman -S android-tools"
  elif command -v dnf >/dev/null 2>&1; then
    bilgi "Fedora algılandı"
    $SUDO dnf install -y python3 python3-pip
  elif [ "$(uname)" = "Darwin" ]; then
    bilgi "macOS algılandı"
    command -v brew >/dev/null 2>&1 && brew install python || uyari "Homebrew yok; python3'ün kurulu olduğundan emin olun."
    uyari "ADB için: brew install android-platform-tools"
  else
    uyari "Paket yöneticisi tanınmadı; python3 (3.8+) kurulu olmalı."
  fi
}

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then python_kur; PY="$(command -v python3 || command -v python)"; fi
[ -z "$PY" ] && hata "Python bulunamadı."
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || hata "Python 3.8+ gerekli."
bilgi "Python: $("$PY" --version)"

if "$PY" -m pip install --user "$DIZIN" 2>/dev/null || "$PY" -m pip install --user --break-system-packages "$DIZIN" 2>/dev/null; then
  bilgi "pip ile kuruldu: 'alperdroid' komutu hazır (gerekirse ~/.local/bin PATH'e eklenmeli)."
else
  uyari "pip kurulumu yapılamadı; çalıştırıcı betik oluşturuluyor."
  HEDEF="${PREFIX:-$HOME/.local}/bin"; mkdir -p "$HEDEF"
  printf '#!/bin/sh\nPYTHONPATH="%s${PYTHONPATH:+:$PYTHONPATH}" exec "%s" -m alperdroid "$@"\n' "$DIZIN" "$PY" > "$HEDEF/alperdroid"
  chmod +x "$HEDEF/alperdroid"
  bilgi "Kuruldu: $HEDEF/alperdroid"
fi

bilgi "Testler çalıştırılıyor…"
(cd "$DIZIN" && "$PY" -m unittest discover -s testler >/dev/null 2>&1 && bilgi "Tüm testler geçti ✔") || uyari "Bazı testler başarısız; ayrıntı için: python3 -m unittest discover -s testler -v"
printf "\n${YESIL}Hazır!${SIFIR} Başlamak için:  alperdroid   (menü)   veya   alperdroid analiz uygulama.apk\n"
