#!/usr/bin/env bash
# Rehearse package operations without touching system dpkg or a real home.
set -euo pipefail
[[ $# == 1 && -x "$1" ]] || exit 2
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tool=$(dirname "$0")/linux-package.sh
openssl genpkey -algorithm ED25519 -out "$work/test.pem"
openssl pkey -in "$work/test.pem" -pubout -out "$work/test.pub"
for version in 1 2; do
  "$tool" build "$1" "$work/$version" "0.1.0~rehearsal$version"
  "$tool" sign "$work/$version" "$work/test.pem"
  "$tool" verify "$work/$version" "$work/test.pub"
done
# Empty dpkg database. Shared libraries are exercised separately by native UI tests.
unshare --user --map-root-user --net bash -eu -o pipefail -s -- "$work" "$1" <<'INNER'
root=$1/root
database=$root/var/lib/dpkg
wallet=$root/home/test/.local/share/org.hacash.desktop/offline-wallet
mkdir -p "$database/updates" "$database/info" "$wallet"
touch "$database/status" "$database/available"
printf 'keep' >"$wallet/sentinel"
for version in 1 2 1; do
  dpkg --log="$root/dpkg.log" --root="$root" --force-depends --install "$1/$version/hacash-desktop.deb"
  [[ $(dpkg-query --admindir="$database" -W -f='${Version}' hacash-desktop) == "0.1.0~rehearsal$version" ]]
  cmp "$2" "$root/usr/bin/hacash-desktop"
  [[ $(cat "$wallet/sentinel") == keep ]]
done
dpkg --log="$root/dpkg.log" --root="$root" --remove hacash-desktop
[[ ! -e "$root/usr/bin/hacash-desktop" && $(cat "$wallet/sentinel") == keep ]]
echo 'Install, upgrade, rollback, remove and wallet sentinel checks passed in private dpkg root.'
INNER
