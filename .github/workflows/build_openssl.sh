#!/bin/bash
set -e
set -x

shlib_sed() {
  # modify the shlib version to a unique one to make sure the dynamic
  # linker doesn't load the system one.
  sed -i "s/^SHLIB_MAJOR=.*/SHLIB_MAJOR=100/" Makefile
  sed -i "s/^SHLIB_MINOR=.*/SHLIB_MINOR=0.0/" Makefile
  sed -i "s/^SHLIB_VERSION_NUMBER=.*/SHLIB_VERSION_NUMBER=100.0.0/" Makefile
}

apply_patches() {
  # Apply the CVE patch-of-patch files we ship for OpenSSL 1.1.1i. The
  # openssl_patches/ directory is a placeholder that's only populated when this
  # sp ships OpenSSL-level CVEs; an absent/empty directory is a no-op.
  if [[ "${VERSION}" == "1.1.1i" ]]; then
    shopt -s nullglob
    for p in "${GITHUB_WORKSPACE:-$OLDPWD}"/openssl_patches/*.patch; do
      echo "Applying $p"
      git apply --ignore-whitespace --whitespace=nowarn "$p"
    done
    shopt -u nullglob
  fi
}

if [[ "${TYPE}" == "openssl" ]]; then
  curl -LO "https://www.openssl.org/source/openssl-${VERSION}.tar.gz"
  tar zxf "openssl-${VERSION}.tar.gz"
  pushd "openssl-${VERSION}"
  apply_patches
  # CONFIG_FLAGS is a global coming from a previous step
  ./config ${CONFIG_FLAGS} -fPIC --prefix="${OSSL_PATH}"
  shlib_sed
  make depend
  make -j"$(nproc)"
  # avoid installing the docs (for performance)
  # https://github.com/openssl/openssl/issues/6685#issuecomment-403838728
  make install_sw install_ssldirs
  popd
elif [[ "${TYPE}" == "libressl" ]]; then
  curl -LO "https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-${VERSION}.tar.gz"
  tar zxf "libressl-${VERSION}.tar.gz"
  pushd "libressl-${VERSION}"
  ./config -Wl -Wl,-Bsymbolic-functions -fPIC shared --prefix="${OSSL_PATH}"
  shlib_sed
  make -j"$(nproc)" install
  popd
fi
