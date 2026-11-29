#!/bin/sh
# =====================================================================
# Hyena DMARC Reporting Suite - RPM package builder
# VERSION 1.0.1
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Builds a noarch .rpm from /tmp/hyena-payload.tgz using rpmbuild.
#   Usage: sh build-rpm.sh [payload.tgz] [spec] [outdir]
# =====================================================================
set -e

PAYLOAD="${1:-/tmp/hyena-payload.tgz}"
SPEC_IN="${2:-/tmp/hyena.spec}"
OUTDIR="${3:-/tmp}"

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "Installing rpm-build..."
    (yum -y install rpm-build >/dev/null 2>&1 || dnf -y install rpm-build >/dev/null 2>&1)
fi

WORK="$(mktemp -d)"
tar xzf "$PAYLOAD" -C "$WORK" VERSION
VER="$(cat "$WORK/VERSION")"

TOP="$WORK/rpmbuild"
mkdir -p "$TOP/SOURCES" "$TOP/SPECS" "$TOP/BUILD" "$TOP/RPMS" "$TOP/SRPMS"
cp "$PAYLOAD" "$TOP/SOURCES/hyena-payload.tgz"
sed "s/__VERSION__/$VER/g" "$SPEC_IN" > "$TOP/SPECS/hyena.spec"

rpmbuild --define "_topdir $TOP" -bb "$TOP/SPECS/hyena.spec"

RPM="$(find "$TOP/RPMS" -name '*.rpm' | head -1)"
cp "$RPM" "$OUTDIR/"
OUT="$OUTDIR/$(basename "$RPM")"
echo "Built: $OUT"
rpm -qip "$OUT"
echo "--- contents (top) ---"
rpm -qlp "$OUT" | sed -n '1,20p'
rm -rf "$WORK"
