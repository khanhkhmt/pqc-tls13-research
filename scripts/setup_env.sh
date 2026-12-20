#!/usr/bin/env bash
# Dựng môi trường thực nghiệm CÔ LẬP trong thư mục .deps/ của dự án.
# Không dùng sudo, không đụng tới OpenSSL hệ thống.
#
#   bash scripts/setup_env.sh
#   BUILD_ROOT=/duong/dan/khac bash scripts/setup_env.sh   # build ở ổ khác nếu thiếu chỗ
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS="$ROOT/.deps"
BUILD_ROOT="${BUILD_ROOT:-$DEPS/build}"
PYTHON="${PYTHON:-python3}"
JOBS="${JOBS:-$(nproc)}"

OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
LIBOQS_VERSION=0.17.0
LIBOQS_COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83

mkdir -p "$DEPS" "$BUILD_ROOT"

echo "== [1/4] Python venv"
[ -x "$DEPS/venv/bin/python" ] || "$PYTHON" -m venv "$DEPS/venv"
"$DEPS/venv/bin/pip" install --quiet --no-cache-dir --disable-pip-version-check -r "$ROOT/requirements.txt"

echo "== [2/4] OpenSSL $OPENSSL_VERSION"
if [ ! -x "$DEPS/openssl/bin/openssl" ]; then
  tarball="$BUILD_ROOT/openssl-$OPENSSL_VERSION.tar.gz"
  [ -f "$tarball" ] || curl -fsSL -o "$tarball" \
    "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"
  echo "$OPENSSL_SHA256  $tarball" | sha256sum -c -
  tar -xzf "$tarball" -C "$BUILD_ROOT"
  ( cd "$BUILD_ROOT/openssl-$OPENSSL_VERSION"
    # enable-ec_nistp_64_gcc_128: bản P-256/P-384/P-521 64-bit tối ưu, đúng như gói
    # của Debian/Ubuntu. Thiếu cờ này P-384 chậm hơn nhiều lần và so sánh sẽ bị lệch.
    ./Configure linux-x86_64 --prefix="$DEPS/openssl" --openssldir="$DEPS/openssl/ssl" \
      --libdir=lib shared enable-ec_nistp_64_gcc_128 no-docs no-tests \
      "-Wl,-rpath,$DEPS/openssl/lib" > configure.log
    make -s -j"$JOBS" > make.log 2>&1
    make -s install_sw install_ssldirs > install.log 2>&1 )
  rm -rf "$BUILD_ROOT/openssl-$OPENSSL_VERSION"
fi
"$DEPS/openssl/bin/openssl" version

echo "== [3/4] liboqs $LIBOQS_VERSION"
if [ ! -f "$DEPS/liboqs/lib/liboqs.so" ]; then
  src="$BUILD_ROOT/liboqs"
  [ -d "$src/.git" ] || git clone -q --depth 1 --branch "$LIBOQS_VERSION" \
    https://github.com/open-quantum-safe/liboqs.git "$src"
  got="$(git -C "$src" rev-parse HEAD)"
  [ "$got" = "$LIBOQS_COMMIT" ] || { echo "liboqs commit lạ: $got"; exit 1; }
  # OQS_USE_OPENSSL=OFF: liboqs dùng SHA-3 của chính nó. Nếu liên kết với OpenSSL 3.5, Python sẽ
  # không nạp được vì tiến trình đã có sẵn libcrypto 3.0 của hệ thống.
  "$DEPS/venv/bin/cmake" -S "$src" -B "$src/build" -G Ninja \
    -DCMAKE_MAKE_PROGRAM="$DEPS/venv/bin/ninja" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$DEPS/liboqs" -DCMAKE_INSTALL_LIBDIR=lib \
    -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON \
    -DOQS_USE_OPENSSL=OFF \
    -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" \
    > "$BUILD_ROOT/liboqs-cmake.log"
  "$DEPS/venv/bin/ninja" -C "$src/build" -j "$JOBS" install > "$BUILD_ROOT/liboqs-build.log"
  rm -rf "$src"
fi

echo "== [4/4] Chương trình đo viết bằng C"
if [ -f "$ROOT/src/benchmark/native/Makefile" ]; then
  make -s -C "$ROOT/src/benchmark/native" DEPS="$DEPS"
fi
echo "Xong. Kiểm tra: $DEPS/venv/bin/python scripts/run.py check"
