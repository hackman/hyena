#!/bin/sh
# =====================================================================
# Hyena DMARC Reporting Suite - proper Debian source+binary package build
# VERSION 1.0.1
# Copyright (C) 2025 Marian Marinov <mm@yuhu.biz>
# Licensed under the GNU General Public License v2 - see the LICENSE file.
#
# Builds a policy-compliant .deb (FHS layout, debhelper 13, 3.0 (quilt))
# with dpkg-buildpackage and runs lintian.
#   Usage: sh build-debsrc.sh [repo-root] [outdir]
# Build-deps: build-essential debhelper devscripts dpkg-dev lintian
# =====================================================================
set -e

SRCROOT="${1:-$(pwd)}"
OUT="${2:-/tmp}"
VER="$(cat "$SRCROOT/VERSION")"

WORK="$(mktemp -d)"
D="$WORK/hyena-$VER"
mkdir -p "$D"

# Upstream tree (everything except packaging/ and dist/).
cp -r "$SRCROOT"/bin "$SRCROOT"/lib "$SRCROOT"/web "$SRCROOT"/config "$SRCROOT"/deploy "$D"/
cp "$SRCROOT"/README.md "$SRCROOT"/INSTALL.md "$SRCROOT"/DOMAIN_SETUP.md \
   "$SRCROOT"/ARTICLE.md "$SRCROOT"/LICENSE "$SRCROOT"/VERSION "$D"/

# Debian packaging tree.
cp -r "$SRCROOT"/packaging/debian "$D"/debian
chmod +x "$D"/debian/rules

# .orig tarball (upstream only, no debian/).
tar czf "$WORK/hyena_${VER}.orig.tar.gz" -C "$WORK" --exclude="hyena-$VER/debian" "hyena-$VER"

# Build source + binary.
cd "$D"
dpkg-buildpackage -us -uc

echo "=========================================================="
ls -1 "$WORK"/*.deb "$WORK"/*.dsc 2>/dev/null
cp "$WORK"/*.deb "$OUT"/ 2>/dev/null || true

echo "=== lintian ==="
lintian --tag-display-limit 0 "$WORK"/hyena_${VER}-1_*.changes 2>&1 || true

rm -rf "$WORK"
