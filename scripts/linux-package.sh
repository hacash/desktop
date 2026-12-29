#!/usr/bin/env bash
# Usage: linux-package.sh build BINARY NEW_OUTPUT_DIR VERSION
#        linux-package.sh sign PACKAGE_DIR SIGNING_KEY_PEM
#        linux-package.sh verify PACKAGE_DIR TRUSTED_PUBLIC_KEY_PEM
set -euo pipefail
umask 077
case "${1:-}" in
 build)
  [[ $# == 4 && -x "$2" && "$4" =~ ^[0-9][0-9.a-z+~-]*$ ]] || exit 2
  # Weak imports have runtime fallbacks and do not raise the minimum libc.
  libc=$(LC_ALL=C readelf --wide --version-info "$2" |
    sed -nE '/Flags: WEAK/!s/.*Name: GLIBC_([0-9.]+) .*/\1/p' | sort -Vu | tail -1)
  [[ -n "$libc" ]] || { echo "Missing glibc version requirements" >&2; exit 1; }
  if [[ -n ${DESKTOP_GLIBC_MAX:-} ]] && dpkg --compare-versions "$libc" gt "$DESKTOP_GLIBC_MAX"; then
    echo "Desktop requires glibc $libc, expected at most $DESKTOP_GLIBC_MAX" >&2
    exit 1
  fi
  mkdir -- "$3"
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  mkdir -p "$tmp/root/DEBIAN" "$tmp/root/usr/bin" "$tmp/root/usr/share/applications"
  chmod 755 "$tmp/root" "$tmp/root/DEBIAN" "$tmp/root/usr" "$tmp/root/usr/bin" "$tmp/root/usr/share" "$tmp/root/usr/share/applications"
  install -m755 "$2" "$tmp/root/usr/bin/hacash-desktop"
  cat >"$tmp/root/DEBIAN/control" <<CONTROL
Package: hacash-desktop
Version: $4
Architecture: $(dpkg --print-architecture)
Maintainer: Hacash Desktop
Depends: libc6 (>= $libc), libgtk-3-0, libwebkit2gtk-4.1-0, libgl1, libx11-6
Description: Hacash node, explorer and offline wallet
CONTROL
  for mode in online offline; do
   flag=
   if [[ $mode == offline ]]; then flag=" --offline"; fi
   file="$tmp/root/usr/share/applications/hacash-$mode.desktop"
   cat >"$file" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Hacash Desktop ($mode)
Exec=/usr/bin/hacash-desktop$flag
Categories=Finance;
Terminal=false
DESKTOP
   chmod 644 "$file"
  done
  chmod 644 "$tmp/root/DEBIAN/control"
  dpkg-deb --root-owner-group -Zgzip -z2 --build "$tmp/root" "$3/hacash-desktop.deb"
  ;;
 sign|verify)
  [[ $# == 3 && -f "$2/hacash-desktop.deb" && -f "$3" ]] || exit 2
  # Bind the signature to the package bytes, independent of its file name.
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  openssl dgst -sha256 -binary "$2/hacash-desktop.deb" >"$tmp/digest"
  if [[ $1 == sign ]]; then
   openssl pkeyutl -sign -rawin -inkey "$3" -in "$tmp/digest" -out "$tmp/sig"
   install -m644 "$tmp/sig" "$2/hacash-desktop.deb.sig"
  else
   openssl pkeyutl -verify -rawin -pubin -inkey "$3" -in "$tmp/digest" -sigfile "$2/hacash-desktop.deb.sig"
   dpkg-deb --show "$2/hacash-desktop.deb"
  fi
  ;;
 *) head -4 "$0" >&2; exit 2;;
esac
