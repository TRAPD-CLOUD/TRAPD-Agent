#!/bin/bash
# Installers for the lab test of local prevention: each unpacks many new files,
# most of them compressed, as fast as it can, and then once more over the first
# installation. Runs in a folder of the test and writes only next to it.
set -e
pdf=$PWD/$(grep -m1 pdf .manifest)
jpg=$PWD/$(grep -m1 jpg .manifest)
top=$(realpath ..)
noise() { head -c "$1" /dev/urandom; }

case $1 in
dpkg)
    pkg=$top/pkg root=$top/root
    mkdir -p "$pkg/DEBIAN" "$pkg/opt/labpkg" "$root/var/lib/dpkg/updates" "$root/var/lib/dpkg/info"
    touch "$root/var/lib/dpkg/status"
    for i in $(seq 80); do
        noise 40000 > "$pkg/opt/labpkg/d$i.bin"
        gzip -c "$pdf" > "$pkg/opt/labpkg/d$i.gz"
        cp "$pdf" "$pkg/opt/labpkg/m$i.pdf"
    done
    printf '%s\n' 'Package: trapd-lab' 'Version: 1' 'Architecture: all' \
        'Maintainer: lab <lab@example.test>' 'Description: lab' > "$pkg/DEBIAN/control"
    dpkg-deb -b "$pkg" "$top/a.deb"
    dpkg --root="$root" --force-all -i "$top/a.deb"
    sleep 1.2
    dpkg --root="$root" --force-all -i "$top/a.deb"
    test "$(ls "$root/opt/labpkg" | wc -l)" = 240
    ;;
pip)
    src=$top/w/labpkg
    mkdir -p "$src"
    touch "$src/__init__.py"
    for i in $(seq 80); do
        echo "x = $i" > "$src/m$i.py"
        noise 30000 > "$src/d$i.dat"
        cp "$jpg" "$src/i$i.jpg"
    done
    python3 - "$top" <<'PY'
import os, sys, zipfile
top = sys.argv[1]
info = "labpkg-1.dist-info/"
with zipfile.ZipFile(top + "/labpkg-1-py3-none-any.whl", "w", zipfile.ZIP_DEFLATED) as z:
    for name in sorted(os.listdir(top + "/w/labpkg")):
        z.write(top + "/w/labpkg/" + name, "labpkg/" + name)
    z.writestr(info + "METADATA", "Metadata-Version: 2.1\nName: labpkg\nVersion: 1\n")
    z.writestr(info + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    z.writestr(info + "RECORD", "")
PY
    for _ in 1 2; do
        python3 -m pip install -q --no-index --no-deps --upgrade --target "$top/site" \
            "$top/labpkg-1-py3-none-any.whl"
        sleep 1.2
    done
    test -f "$top/site/labpkg/d80.dat"
    ;;
npm)
    mkdir -p "$top/np" "$top/app"
    for i in $(seq 80); do
        noise 30000 > "$top/np/d$i.node"
        echo "module.exports = $i" > "$top/np/i$i.js"
        cp "$jpg" "$top/np/p$i.jpg"
    done
    echo '{"name":"lab-pkg","version":"1.0.0"}' > "$top/np/package.json"
    echo '{"name":"app","version":"1.0.0"}' > "$top/app/package.json"
    (cd "$top/np" && npm pack --silent --pack-destination "$top")
    cd "$top/app"
    for _ in 1 2; do
        npm install --offline --no-audit --no-fund --silent --force "$top/lab-pkg-1.0.0.tgz"
        sleep 1.2
    done
    test -f node_modules/lab-pkg/d80.node
    ;;
self_extracting)
    mkdir "$top/sfx"
    for i in $(seq 100); do
        noise 60000 > "$top/sfx/part$i.cab"
        noise 60000 > "$top/sfx/blob$i"
        cp "$pdf" "$top/sfx/h$i.pdf"
    done
    printf '%s\n' '#!/bin/sh' 'mkdir -p "$1"' 'tail -n +5 "$0" | tar xz -C "$1"' 'exit' \
        > "$top/setup.run"
    tar cz -C "$top/sfx" . >> "$top/setup.run"
    for _ in 1 2; do
        sh "$top/setup.run" "$top/inst"
        sleep 1.2
    done
    test -f "$top/inst/part100.cab"
    ;;
update_among_documents)
    # Replaces readable documents by new versions and puts packed data beside.
    for file in Documents/*.*; do
        cp "$file" "$file.new"
        noise 60000 > "$file.cab"
        noise 60000 > "Documents/$(basename "$file" | tr . _)"
        mv "$file.new" "$file"
    done
    ;;
esac
