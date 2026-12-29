#!/usr/bin/env bash
# Local packaging rehearsal only. Never install the test key as a trust root.
set -euo pipefail
umask 077
[[ $# == 1 && -x "$1" ]] || exit 2
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tool=$(dirname "$0")/linux-package.sh
openssl genpkey -algorithm ED25519 -out "$work/temporary.pem"
openssl pkey -in "$work/temporary.pem" -pubout -out "$work/public.pem"
"$tool" build "$1" "$work/out" 0.1.0~rehearsal
"$tool" sign "$work/out" "$work/temporary.pem"
"$tool" verify "$work/out" "$work/public.pem"
dpkg-deb -x "$work/out/hacash-desktop.deb" "$work/install"
cmp "$1" "$work/install/usr/bin/hacash-desktop"
printf x >> "$work/out/hacash-desktop.deb"
if "$tool" verify "$work/out" "$work/public.pem" >/dev/null 2>&1; then
 echo 'Modified package accepted' >&2
 exit 1
fi
echo 'Package extraction matched. Modified package rejected.'
