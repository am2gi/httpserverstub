#!/usr/bin/env bash
set -euo pipefail

NAME="httpserverstub"
SRC="${NAME}.c"
OUT="bin"

if [ ! -f "$SRC" ]; then
    echo "ERROR: $SRC not found in $(pwd)"
    exit 1
fi

mkdir -p "$OUT"

CFLAGS="-std=c11 -O2 -Wall -Wextra -Wpedantic -Wconversion"
CFLAGS+=" -fstack-protector-strong -fstack-clash-protection"
CFLAGS+=" -D_FORTIFY_SOURCE=2 -D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64"
CFLAGS+=" -fPIE -pie"
CFLAGS+=" -Wl,-z,relro,-z,now -Wl,-z,noexecstack"

declare -A CC_MAP=(
    [x86_64]="x86_64-linux-gnu-gcc"
    [i686]="i686-linux-gnu-gcc"
    [aarch64]="aarch64-linux-gnu-gcc"
    [armv7l]="arm-linux-gnueabihf-gcc"
    [riscv64]="riscv64-linux-gnu-gcc"
)

ORDER=(x86_64 i686 aarch64 armv7l riscv64)

built=0
skipped=0

echo "====================================="
echo " Building $NAME for all architectures"
echo "====================================="
echo ""

for arch in "${ORDER[@]}"; do
    cc="${CC_MAP[$arch]}"

    if [ "$arch" = "x86_64" ] && ! command -v "$cc" &>/dev/null; then
        cc="gcc"
    fi

    if ! command -v "$cc" &>/dev/null; then
        echo "[SKIP] $arch — compiler $cc not installed"
        ((skipped++)) || true
        continue
    fi

    echo -n "[BUILD] $arch ($cc) ... "

    bin="${OUT}/${NAME}-${arch}"

    if $cc "$SRC" -o "$bin" $CFLAGS 2>/dev/null; then
        tar -czf "${OUT}/${NAME}-${arch}.tar.gz" \
            -C "$OUT" "${NAME}-${arch}"
        rm -f "$bin"
        size=$(du -h "${OUT}/${NAME}-${arch}.tar.gz" | cut -f1)
        echo "OK ($size)"
        ((built++)) || true
    else
        echo "FAILED"
        rm -f "$bin"
        ((skipped++)) || true
    fi
done

echo ""
echo "====================================="
echo " Result: $built built, $skipped skipped"
echo "====================================="

if [ "$built" -gt 0 ]; then
    echo ""
    ls -lh "$OUT"/*.tar.gz
fi
