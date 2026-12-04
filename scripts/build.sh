#!/usr/bin/env bash
# Build liboqs 0.16.0 (pinned) + the patched Bitcoin Core v32.1. PROTOTYPE - NOT AUDITED.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Clone Bitcoin Core v32.1 and apply patches/0001–0005 if the tree is not already patched.
if [ ! -f "$ROOT/bitcoin/src/script/pqsig.cpp" ]; then
  if [ ! -d "$ROOT/bitcoin/.git" ]; then
    git clone --branch v32.1 --depth 1 https://github.com/bitcoin/bitcoin.git "$ROOT/bitcoin"
  fi
  for p in "$ROOT"/patches/*.patch; do
    echo "Applying $(basename "$p")"
    git -C "$ROOT/bitcoin" apply --check "$p"
    git -C "$ROOT/bitcoin" apply "$p"
  done
fi

# Install Debian build deps only if they are missing (needs sudo when something is not installed).
DEPS=(cmake ninja-build g++ libboost-dev libevent-dev libsqlite3-dev pkg-config)
missing=()
for pkg in "${DEPS[@]}"; do
  if ! dpkg -s "$pkg" >/dev/null 2>&1; then
    missing+=("$pkg")
  fi
done
if [ ${#missing[@]} -gt 0 ]; then
  sudo apt-get install -y "${missing[@]}"
fi
# Official BIP-360 construction vectors (pinned; needed by tools/check_bip360_vectors.py).
BIPS_PIN="$(awk 'NR==1{print; exit}' "$ROOT/BIPS_PIN.txt")"
if [ ! -f "$ROOT/bips-ref/bip-0360/ref-impl/common/tests/data/p2mr_construction.json" ]; then
  rm -rf "$ROOT/bips-ref"
  git clone --filter=blob:none --sparse https://github.com/bitcoin/bips.git "$ROOT/bips-ref"
  git -C "$ROOT/bips-ref" sparse-checkout set bip-0360
  git -C "$ROOT/bips-ref" fetch --depth 1 origin "$BIPS_PIN"
  git -C "$ROOT/bips-ref" checkout --detach "$BIPS_PIN"
fi

[ -d "$ROOT/liboqs" ] || git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git "$ROOT/liboqs"
ALGS="SIG_ml_dsa_44;SIG_slh_dsa_pure_sha2_128s;SIG_falcon_padded_512"
# Consensus build (review response R7): portable C only, no runtime CPU dispatch, no OpenSSL.
# src/script/pqsig.cpp refuses to compile against anything else.
cmake -S "$ROOT/liboqs" -B "$ROOT/oqs-build-portable" -GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
  -DOQS_MINIMAL_BUILD="$ALGS" -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic \
  -DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF -DOQS_ENABLE_SIG_falcon_padded_512_avx2=OFF \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_INSTALL_PREFIX="$ROOT/oqs-install-portable"
ninja -C "$ROOT/oqs-build-portable" install
# Shared library: only used by the Python test framework for keygen/signing (not consensus).
for t in shared; do
  S=OFF; [ $t = shared ] && S=ON
  cmake -S "$ROOT/liboqs" -B "$ROOT/oqs-build-$t" -GNinja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=$S \
    -DOQS_MINIMAL_BUILD="$ALGS" -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_INSTALL_PREFIX="$ROOT/oqs-install-$t"
  ninja -C "$ROOT/oqs-build-$t" install
done
cd "$ROOT/bitcoin"
cmake -B build-pq -GNinja -DLIBOQS_ROOT="$ROOT/oqs-install-portable" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_GUI=OFF -DENABLE_WALLET=ON -DWITH_ZMQ=OFF -DENABLE_IPC=OFF -DBUILD_BENCH=OFF
ninja -C build-pq bitcoind bitcoin-cli test_bitcoin
# Optional: fuzz binary (separate tree; BUILD_FOR_FUZZING disables the normal targets)
#   cmake -B build-fuzz -GNinja -DBUILD_FOR_FUZZING=ON -DLIBOQS_ROOT="$ROOT/oqs-install-portable" -DENABLE_IPC=OFF -DWITH_ZMQ=OFF
#   ninja -C build-fuzz fuzz && FUZZ=pqsig_verify build-fuzz/bin/fuzz <corpus-dir>   (also FUZZ=p2mr_script)
