#!/bin/bash
# Builds one cryptography wheel inside a quay.io/pypa manylinux/musllinux image
# (run by the "manylinux" job of wheel-builder.yml via `docker run`).
# Inputs (env): PLATFORM, PY, ABI, ARCH, OPENSSL_VERSION, PYPY_URL, PIP_INDEX_URL.
set -euo pipefail

if [ -n "${PYPY_URL:-}" ]; then
  # PyPy 3.6 is not in any manylinux image that still exists on quay.io, so
  # install the portable pypy.org build the 3.4.8 pp36 wheels were made with.
  curl -sSfL --retry 5 -o /tmp/pypy.tar.bz2 "${PYPY_URL}"
  mkdir -p /opt/pypy
  tar xjf /tmp/pypy.tar.bz2 -C /opt/pypy --strip-components=1
  PYTHON=/opt/pypy/bin/pypy3
  "${PYTHON}" -m ensurepip
else
  PYTHON=/opt/python/${PY}/bin/python
fi
"${PYTHON}" -VV

# OpenSSL (static, fPIC). openssl_patches/ is optional: an absent/empty
# directory means no OpenSSL-level fixes; any patch present must apply.
curl -sSfL --retry 5 -o /tmp/openssl.tgz "https://github.com/openssl/openssl/archive/refs/tags/${OPENSSL_VERSION}.tar.gz"
tar xzf /tmp/openssl.tgz -C /tmp/
pushd "/tmp/openssl-${OPENSSL_VERSION}"
shopt -s nullglob
patches=( /src/openssl_patches/*.patch )
shopt -u nullglob
if [ "${#patches[@]}" -eq 0 ]; then
  echo "No OpenSSL patches to apply."
else
  for p in "${patches[@]}"; do
    echo "Applying ${p}"
    git apply --ignore-whitespace --whitespace=nowarn "${p}"
  done
fi
./config no-shared no-ssl2 no-ssl3 -fPIC --prefix=/opt/pyca/cryptography/openssl
make -j"$(nproc)"
make install_sw
popd

# Rust 1.54.0 - the stable toolchain on 3.4.8's release date (2021-08-24).
export CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
export PATH=/usr/local/cargo/bin:$PATH
if [ -e /etc/alpine-release ]; then
  curl -sSf --retry 5 https://sh.rustup.rs -o /tmp/rustup-init.sh
  sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain 1.54.0 --no-modify-path
else
  curl -sSf --retry 5 "https://static.rust-lang.org/rustup/archive/1.25.0/${ARCH}-unknown-linux-gnu/rustup-init" -o /tmp/rustup-init
  chmod +x /tmp/rustup-init
  /tmp/rustup-init -y --profile minimal --default-toolchain 1.54.0 --no-modify-path
fi
rustc -V

# PyPy bundles cffi without a RECORD, so a plain upgrade cannot uninstall it:
# --ignore-installed there only (on CPython it would overlay the image's newer
# setuptools files on the pinned one). wheel==0.37.0 built the public 3.4.8.
IGNORE=""
if [ -n "${PYPY_URL:-}" ] || [[ "${PY}" == pp* ]]; then IGNORE="--ignore-installed"; fi
"${PYTHON}" -m pip install -U ${IGNORE} pip
"${PYTHON}" -m pip install -U ${IGNORE} "setuptools==57.4.0" "wheel==0.37.0" six setuptools-rust \
  "cffi; platform_python_implementation != 'PyPy'"
"${PYTHON}" -m pip list

cd /src
rm -rf build dist tmpwheelhouse
mkdir -p tmpwheelhouse wheelhouse
ABI_FLAG=""
if [ -n "${ABI}" ]; then ABI_FLAG="--py-limited-api=${ABI}"; fi
LDFLAGS="-L/opt/pyca/cryptography/openssl/lib" \
  CFLAGS="-I/opt/pyca/cryptography/openssl/include -Wl,--exclude-libs,ALL" \
  "${PYTHON}" setup.py bdist_wheel ${ABI_FLAG}
mv dist/cryptography*.whl tmpwheelhouse/
auditwheel repair --plat "${PLATFORM}" tmpwheelhouse/cryptograph*.whl -w wheelhouse/
ls -l wheelhouse/

"${PYTHON}" -m pip install --no-index -f wheelhouse/ cryptography
"${PYTHON}" -c "from cryptography.hazmat.backends.openssl.backend import backend;print('Loaded: ' + backend.openssl_version_text());print('Linked Against: ' + backend._ffi.string(backend._lib.OPENSSL_VERSION_TEXT).decode('ascii'))"
