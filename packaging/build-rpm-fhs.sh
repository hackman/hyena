#!/bin/sh
# =====================================================================
# Hyena DMARC Reporting Suite - Fedora/EL FHS-compliant RPM build
# VERSION 1.0.1
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Builds a policy-compliant SRPM + noarch RPM (FHS layout) and runs rpmlint.
#   Usage: sh build-rpm-fhs.sh <repo-dir | git-URL> [spec] [outdir]
#
# The first argument may be a local checkout OR a git URL (it is cloned). Set
# HYENA_REF to build a specific tag/branch, e.g.:
#   HYENA_REF=1.0.1 sh build-rpm-fhs.sh https://github.com/hackman/hyena.git
# =====================================================================
set -e

SRC_ARG="${1:-$(pwd)}"
SPEC_ARG="${2:-}"
OUT="${3:-/tmp}"

# A git URL is cloned to a temp checkout; anything else is used as-is.
case "$SRC_ARG" in
    *://*|git@*:*|*.git)
        command -v git >/dev/null 2>&1 || (yum -y install git >/dev/null 2>&1 || dnf -y install git >/dev/null 2>&1)
        SRCROOT="$(mktemp -d)/hyena"
        echo "Cloning $SRC_ARG ${HYENA_REF:+(ref $HYENA_REF) }-> $SRCROOT"
        git clone --depth 1 ${HYENA_REF:+--branch "$HYENA_REF"} "$SRC_ARG" "$SRCROOT"
        ;;
    *)
        SRCROOT="$SRC_ARG"
        ;;
esac
SPEC_IN="${SPEC_ARG:-$SRCROOT/packaging/fedora/hyena.spec}"

command -v rpmbuild >/dev/null 2>&1 || (yum -y install rpm-build >/dev/null 2>&1 || dnf -y install rpm-build >/dev/null 2>&1)
command -v rpmlint  >/dev/null 2>&1 || (yum -y install rpmlint  >/dev/null 2>&1 || dnf -y install rpmlint  >/dev/null 2>&1)

VER="$(cat "$SRCROOT/VERSION")"
TOP="$(mktemp -d)"
STAGE="$(mktemp -d)"
mkdir -p "$TOP"/SOURCES "$TOP"/SPECS "$TOP"/BUILD "$TOP"/BUILDROOT "$TOP"/RPMS "$TOP"/SRPMS
mkdir -p "$STAGE/hyena-$VER"

cp -r "$SRCROOT"/bin "$SRCROOT"/lib "$SRCROOT"/web "$SRCROOT"/config "$SRCROOT"/packaging "$STAGE/hyena-$VER"/
cp "$SRCROOT"/README.md "$SRCROOT"/INSTALL.md "$SRCROOT"/DOMAIN_SETUP.md \
   "$SRCROOT"/ARTICLE.md "$SRCROOT"/LICENSE "$SRCROOT"/VERSION "$STAGE/hyena-$VER"/

tar czf "$TOP/SOURCES/hyena-$VER.tar.gz" -C "$STAGE" "hyena-$VER"
sed "s/__VERSION__/$VER/g" "$SPEC_IN" > "$TOP/SPECS/hyena.spec"

rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/hyena.spec"

RPM="$(find "$TOP/RPMS" -name '*.rpm' | head -1)"
SRPM="$(find "$TOP/SRPMS" -name '*.rpm' | head -1)"
cp "$RPM" "$SRPM" "$OUT"/ 2>/dev/null || true
echo "Built: $OUT/$(basename "$RPM")"
echo "Built: $OUT/$(basename "$SRPM")"

echo "=== rpmlint (spec + srpm + rpm) ==="
RLRC="$SRCROOT/packaging/fedora/hyena.rpmlintrc"
if rpmlint --help 2>&1 | grep -q -- '--rpmlintrc' && [ -f "$RLRC" ]; then
    rpmlint --rpmlintrc "$RLRC" "$TOP/SPECS/hyena.spec" "$SRPM" "$RPM" 2>&1 || true
else
    rpmlint "$TOP/SPECS/hyena.spec" "$SRPM" "$RPM" 2>&1 || true
fi

rm -rf "$TOP" "$STAGE"
