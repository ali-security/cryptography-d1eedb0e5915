# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.


import datetime
import itertools
import os
import select
import socket
import subprocess
import sys
import textwrap

import pytest

from cryptography import x509
from cryptography.exceptions import InternalError, _Reasons
from cryptography.hazmat.backends.interfaces import DHBackend, RSABackend
from cryptography.hazmat.backends.openssl.backend import Backend, backend
from cryptography.hazmat.backends.openssl.decode_asn1 import _obj2txt
from cryptography.hazmat.backends.openssl.ec import _sn_to_elliptic_curve
from cryptography.hazmat.backends.openssl.encode_asn1 import _txt2obj_gc
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.modes import CBC
from cryptography.hazmat.primitives.serialization import pkcs7

from ..primitives.fixtures_rsa import RSA_KEY_2048, RSA_KEY_512
from ..primitives.test_dh import P_1536
from ..primitives.test_pkcs7 import _load_cert_key
from ...doubles import (
    DummyAsymmetricPadding,
    DummyCipherAlgorithm,
    DummyHashAlgorithm,
    DummyMode,
)
from ...utils import (
    load_nist_vectors,
    load_vectors_from_file,
    raises_unsupported_algorithm,
)
from ...x509.test_x509 import _load_cert


def skip_if_libre_ssl(openssl_version):
    if "LibreSSL" in openssl_version:
        pytest.skip("LibreSSL hard-codes RAND_bytes to use arc4random.")


class TestLibreSkip(object):
    def test_skip_no(self):
        assert skip_if_libre_ssl("OpenSSL 1.0.2h  3 May 2016") is None

    def test_skip_yes(self):
        with pytest.raises(pytest.skip.Exception):
            skip_if_libre_ssl("LibreSSL 2.1.6")


class DummyMGF(object):
    _salt_length = 0


class TestOpenSSL(object):
    def test_backend_exists(self):
        assert backend

    def test_openssl_version_text(self):
        """
        This test checks the value of OPENSSL_VERSION_TEXT.

        Unfortunately, this define does not appear to have a
        formal content definition, so for now we'll test to see
        if it starts with OpenSSL or LibreSSL as that appears
        to be true for every OpenSSL-alike.
        """
        assert backend.openssl_version_text().startswith(
            "OpenSSL"
        ) or backend.openssl_version_text().startswith("LibreSSL")

    def test_openssl_version_number(self):
        assert backend.openssl_version_number() > 0

    def test_supports_cipher(self):
        assert backend.cipher_supported(None, None) is False

    def test_register_duplicate_cipher_adapter(self):
        with pytest.raises(ValueError):
            backend.register_cipher_adapter(AES, CBC, None)

    @pytest.mark.parametrize("mode", [DummyMode(), None])
    def test_nonexistent_cipher(self, mode):
        b = Backend()
        b.register_cipher_adapter(
            DummyCipherAlgorithm,
            type(mode),
            lambda backend, cipher, mode: backend._ffi.NULL,
        )
        cipher = Cipher(
            DummyCipherAlgorithm(),
            mode,
            backend=b,
        )
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_CIPHER):
            cipher.encryptor()

    def test_openssl_assert(self):
        backend.openssl_assert(True)
        with pytest.raises(InternalError):
            backend.openssl_assert(False)

    def test_consume_errors(self):
        for i in range(10):
            backend._lib.ERR_put_error(
                backend._lib.ERR_LIB_EVP, 0, 0, b"test_openssl.py", -1
            )

        assert backend._lib.ERR_peek_error() != 0

        errors = backend._consume_errors()

        assert backend._lib.ERR_peek_error() == 0
        assert len(errors) == 10

    def test_ssl_ciphers_registered(self):
        meth = backend._lib.SSLv23_method()
        ctx = backend._lib.SSL_CTX_new(meth)
        assert ctx != backend._ffi.NULL
        backend._lib.SSL_CTX_free(ctx)

    def test_evp_ciphers_registered(self):
        cipher = backend._lib.EVP_get_cipherbyname(b"aes-256-cbc")
        assert cipher != backend._ffi.NULL

    def test_unknown_error_in_cipher_finalize(self):
        cipher = Cipher(AES(b"\0" * 16), CBC(b"\0" * 16), backend=backend)
        enc = cipher.encryptor()
        enc.update(b"\0")
        backend._lib.ERR_put_error(0, 0, 1, b"test_openssl.py", -1)
        with pytest.raises(InternalError):
            enc.finalize()

    def test_large_key_size_on_new_openssl(self):
        parameters = dsa.generate_parameters(2048, backend)
        param_num = parameters.parameter_numbers()
        assert param_num.p.bit_length() == 2048
        parameters = dsa.generate_parameters(3072, backend)
        param_num = parameters.parameter_numbers()
        assert param_num.p.bit_length() == 3072

    def test_int_to_bn(self):
        value = (2 ** 4242) - 4242
        bn = backend._int_to_bn(value)
        assert bn != backend._ffi.NULL
        bn = backend._ffi.gc(bn, backend._lib.BN_clear_free)

        assert bn
        assert backend._bn_to_int(bn) == value

    def test_int_to_bn_inplace(self):
        value = (2 ** 4242) - 4242
        bn_ptr = backend._lib.BN_new()
        assert bn_ptr != backend._ffi.NULL
        bn_ptr = backend._ffi.gc(bn_ptr, backend._lib.BN_free)
        bn = backend._int_to_bn(value, bn_ptr)

        assert bn == bn_ptr
        assert backend._bn_to_int(bn_ptr) == value

    def test_bn_to_int(self):
        bn = backend._int_to_bn(0)
        assert backend._bn_to_int(bn) == 0


@pytest.mark.skipif(
    not backend._lib.CRYPTOGRAPHY_NEEDS_OSRANDOM_ENGINE,
    reason="Requires OpenSSL with ENGINE support and OpenSSL < 1.1.1d",
)
@pytest.mark.skip_fips(reason="osrandom engine disabled for FIPS")
class TestOpenSSLRandomEngine(object):
    def setup(self):
        # The default RAND engine is global and shared between
        # tests. We make sure that the default engine is osrandom
        # before we start each test and restore the global state to
        # that engine in teardown.
        current_default = backend._lib.ENGINE_get_default_RAND()
        name = backend._lib.ENGINE_get_name(current_default)
        assert name == backend._lib.Cryptography_osrandom_engine_name

    def teardown(self):
        # we need to reset state to being default. backend is a shared global
        # for all these tests.
        backend.activate_osrandom_engine()
        current_default = backend._lib.ENGINE_get_default_RAND()
        name = backend._lib.ENGINE_get_name(current_default)
        assert name == backend._lib.Cryptography_osrandom_engine_name

    @pytest.mark.skipif(
        sys.executable is None, reason="No Python interpreter available."
    )
    def test_osrandom_engine_is_default(self, tmpdir):
        engine_printer = textwrap.dedent(
            """
            import sys
            from cryptography.hazmat.backends.openssl.backend import backend

            e = backend._lib.ENGINE_get_default_RAND()
            name = backend._lib.ENGINE_get_name(e)
            sys.stdout.write(backend._ffi.string(name).decode('ascii'))
            res = backend._lib.ENGINE_free(e)
            assert res == 1
            """
        )
        engine_name = tmpdir.join("engine_name")

        # If we're running tests via ``python setup.py test`` in a clean
        # environment then all of our dependencies are going to be installed
        # into either the current directory or the .eggs directory. However the
        # subprocess won't know to activate these dependencies, so we'll get it
        # to do so by passing our entire sys.path into the subprocess via the
        # PYTHONPATH environment variable.
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join(sys.path)

        with engine_name.open("w") as out:
            subprocess.check_call(
                [sys.executable, "-c", engine_printer],
                env=env,
                stdout=out,
                stderr=subprocess.PIPE,
            )

        osrandom_engine_name = backend._ffi.string(
            backend._lib.Cryptography_osrandom_engine_name
        )

        assert engine_name.read().encode("ascii") == osrandom_engine_name

    def test_osrandom_sanity_check(self):
        # This test serves as a check against catastrophic failure.
        buf = backend._ffi.new("unsigned char[]", 500)
        res = backend._lib.RAND_bytes(buf, 500)
        assert res == 1
        assert backend._ffi.buffer(buf)[:] != "\x00" * 500

    def test_activate_osrandom_no_default(self):
        backend.activate_builtin_random()
        e = backend._lib.ENGINE_get_default_RAND()
        assert e == backend._ffi.NULL
        backend.activate_osrandom_engine()
        e = backend._lib.ENGINE_get_default_RAND()
        name = backend._lib.ENGINE_get_name(e)
        assert name == backend._lib.Cryptography_osrandom_engine_name
        res = backend._lib.ENGINE_free(e)
        assert res == 1

    def test_activate_builtin_random(self):
        e = backend._lib.ENGINE_get_default_RAND()
        assert e != backend._ffi.NULL
        name = backend._lib.ENGINE_get_name(e)
        assert name == backend._lib.Cryptography_osrandom_engine_name
        res = backend._lib.ENGINE_free(e)
        assert res == 1
        backend.activate_builtin_random()
        e = backend._lib.ENGINE_get_default_RAND()
        assert e == backend._ffi.NULL

    def test_activate_builtin_random_already_active(self):
        backend.activate_builtin_random()
        e = backend._lib.ENGINE_get_default_RAND()
        assert e == backend._ffi.NULL
        backend.activate_builtin_random()
        e = backend._lib.ENGINE_get_default_RAND()
        assert e == backend._ffi.NULL

    def test_osrandom_engine_implementation(self):
        name = backend.osrandom_engine_implementation()
        assert name in [
            "/dev/urandom",
            "CryptGenRandom",
            "getentropy",
            "getrandom",
        ]
        if sys.platform.startswith("linux"):
            assert name in ["getrandom", "/dev/urandom"]
        if sys.platform == "darwin":
            assert name in ["getentropy", "/dev/urandom"]
        if sys.platform == "win32":
            assert name == "CryptGenRandom"

    @pytest.mark.skip(reason="Segfaults with modern CI infrastructure")
    def test_activate_osrandom_already_default(self):
        e = backend._lib.ENGINE_get_default_RAND()
        name = backend._lib.ENGINE_get_name(e)
        assert name == backend._lib.Cryptography_osrandom_engine_name
        res = backend._lib.ENGINE_free(e)
        assert res == 1
        backend.activate_osrandom_engine()
        e = backend._lib.ENGINE_get_default_RAND()
        name = backend._lib.ENGINE_get_name(e)
        assert name == backend._lib.Cryptography_osrandom_engine_name
        res = backend._lib.ENGINE_free(e)
        assert res == 1


@pytest.mark.skipif(
    backend._lib.CRYPTOGRAPHY_NEEDS_OSRANDOM_ENGINE,
    reason="Requires OpenSSL without ENGINE support or OpenSSL >=1.1.1d",
)
class TestOpenSSLNoEngine(object):
    def test_no_engine_support(self):
        assert (
            backend._ffi.string(backend._lib.Cryptography_osrandom_engine_id)
            == b"no-engine-support"
        )
        assert (
            backend._ffi.string(backend._lib.Cryptography_osrandom_engine_name)
            == b"osrandom_engine disabled"
        )

    def test_activate_builtin_random_does_nothing(self):
        backend.activate_builtin_random()

    def test_activate_osrandom_does_nothing(self):
        backend.activate_osrandom_engine()


class TestOpenSSLRSA(object):
    def test_generate_rsa_parameters_supported(self):
        assert backend.generate_rsa_parameters_supported(1, 1024) is False
        assert backend.generate_rsa_parameters_supported(4, 1024) is False
        assert backend.generate_rsa_parameters_supported(3, 1024) is True
        assert backend.generate_rsa_parameters_supported(3, 511) is False

    def test_generate_bad_public_exponent(self):
        with pytest.raises(ValueError):
            backend.generate_rsa_private_key(public_exponent=1, key_size=2048)

        with pytest.raises(ValueError):
            backend.generate_rsa_private_key(public_exponent=4, key_size=2048)

    def test_cant_generate_insecure_tiny_key(self):
        with pytest.raises(ValueError):
            backend.generate_rsa_private_key(
                public_exponent=65537, key_size=511
            )

        with pytest.raises(ValueError):
            backend.generate_rsa_private_key(
                public_exponent=65537, key_size=256
            )

    def test_rsa_padding_unsupported_pss_mgf1_hash(self):
        assert (
            backend.rsa_padding_supported(
                padding.PSS(
                    mgf=padding.MGF1(DummyHashAlgorithm()), salt_length=0
                )
            )
            is False
        )

    def test_rsa_padding_unsupported(self):
        assert backend.rsa_padding_supported(DummyAsymmetricPadding()) is False

    def test_rsa_padding_supported_pkcs1v15(self):
        assert backend.rsa_padding_supported(padding.PKCS1v15()) is True

    def test_rsa_padding_supported_pss(self):
        assert (
            backend.rsa_padding_supported(
                padding.PSS(mgf=padding.MGF1(hashes.SHA1()), salt_length=0)
            )
            is True
        )

    def test_rsa_padding_supported_oaep(self):
        assert (
            backend.rsa_padding_supported(
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA1()),
                    algorithm=hashes.SHA1(),
                    label=None,
                ),
            )
            is True
        )

    @pytest.mark.skipif(
        backend._lib.Cryptography_HAS_RSA_OAEP_MD == 0,
        reason="Requires OpenSSL with rsa_oaep_md (1.0.2+)",
    )
    def test_rsa_padding_supported_oaep_sha2_combinations(self):
        hashalgs = [
            hashes.SHA1(),
            hashes.SHA224(),
            hashes.SHA256(),
            hashes.SHA384(),
            hashes.SHA512(),
        ]
        for mgf1alg, oaepalg in itertools.product(hashalgs, hashalgs):
            assert (
                backend.rsa_padding_supported(
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=mgf1alg),
                        algorithm=oaepalg,
                        label=None,
                    ),
                )
                is True
            )

    def test_rsa_padding_unsupported_mgf(self):
        assert (
            backend.rsa_padding_supported(
                padding.OAEP(
                    mgf=DummyMGF(),  # type: ignore[arg-type]
                    algorithm=hashes.SHA1(),
                    label=None,
                ),
            )
            is False
        )

        assert (
            backend.rsa_padding_supported(
                padding.PSS(mgf=DummyMGF(), salt_length=0)
            )
            is False
        )

    @pytest.mark.skipif(
        backend._lib.Cryptography_HAS_RSA_OAEP_MD == 1,
        reason="Requires OpenSSL without rsa_oaep_md (< 1.0.2)",
    )
    def test_unsupported_mgf1_hash_algorithm_decrypt(self):
        private_key = RSA_KEY_512.private_key(backend)
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_PADDING):
            private_key.decrypt(
                b"0" * 64,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA1(),
                    label=None,
                ),
            )

    @pytest.mark.skipif(
        backend._lib.Cryptography_HAS_RSA_OAEP_MD == 1,
        reason="Requires OpenSSL without rsa_oaep_md (< 1.0.2)",
    )
    def test_unsupported_oaep_hash_algorithm_decrypt(self):
        private_key = RSA_KEY_512.private_key(backend)
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_PADDING):
            private_key.decrypt(
                b"0" * 64,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA1()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

    def test_unsupported_mgf1_hash_algorithm_md5_decrypt(self):
        private_key = RSA_KEY_512.private_key(backend)
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_PADDING):
            private_key.decrypt(
                b"0" * 64,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.MD5()),
                    algorithm=hashes.MD5(),
                    label=None,
                ),
            )


class TestOpenSSLCMAC(object):
    def test_unsupported_cipher(self):
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_CIPHER):
            backend.create_cmac_ctx(DummyCipherAlgorithm())


class TestOpenSSLSignX509Certificate(object):
    def test_requires_certificate_builder(self):
        private_key = RSA_KEY_2048.private_key(backend)

        with pytest.raises(TypeError):
            backend.create_x509_certificate(
                object(), private_key, DummyHashAlgorithm()
            )


class TestOpenSSLSignX509CSR(object):
    def test_requires_csr_builder(self):
        private_key = RSA_KEY_2048.private_key(backend)

        with pytest.raises(TypeError):
            backend.create_x509_csr(
                object(), private_key, DummyHashAlgorithm()
            )


class TestOpenSSLSignX509CertificateRevocationList(object):
    def test_invalid_builder(self):
        private_key = RSA_KEY_2048.private_key(backend)

        with pytest.raises(TypeError):
            backend.create_x509_crl(object(), private_key, hashes.SHA256())


class TestOpenSSLCreateRevokedCertificate(object):
    def test_invalid_builder(self):
        with pytest.raises(TypeError):
            backend.create_x509_revoked_certificate(object())


class TestOpenSSLSerializationWithOpenSSL(object):
    def test_pem_password_cb(self):
        userdata = backend._ffi.new("CRYPTOGRAPHY_PASSWORD_DATA *")
        pw = b"abcdefg"
        password = backend._ffi.new("char []", pw)
        userdata.password = password
        userdata.length = len(pw)
        buflen = 10
        buf = backend._ffi.new("char []", buflen)
        res = backend._lib.Cryptography_pem_password_cb(
            buf, buflen, 0, userdata
        )
        assert res == len(pw)
        assert userdata.called == 1
        assert backend._ffi.buffer(buf, len(pw))[:] == pw
        assert userdata.maxsize == buflen
        assert userdata.error == 0

    def test_pem_password_cb_no_password(self):
        userdata = backend._ffi.new("CRYPTOGRAPHY_PASSWORD_DATA *")
        buflen = 10
        buf = backend._ffi.new("char []", buflen)
        res = backend._lib.Cryptography_pem_password_cb(
            buf, buflen, 0, userdata
        )
        assert res == 0
        assert userdata.error == -1

    def test_unsupported_evp_pkey_type(self):
        key = backend._create_evp_pkey_gc()
        with raises_unsupported_algorithm(None):
            backend._evp_pkey_to_private_key(key)
        with raises_unsupported_algorithm(None):
            backend._evp_pkey_to_public_key(key)

    def test_very_long_pem_serialization_password(self):
        password = b"x" * 1024

        with pytest.raises(ValueError):
            load_vectors_from_file(
                os.path.join(
                    "asymmetric",
                    "Traditional_OpenSSL_Serialization",
                    "key1.pem",
                ),
                lambda pemfile: (
                    backend.load_pem_private_key(
                        pemfile.read().encode(), password
                    )
                ),
            )


class TestOpenSSLEllipticCurve(object):
    def test_sn_to_elliptic_curve_not_supported(self):
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_ELLIPTIC_CURVE):
            _sn_to_elliptic_curve(backend, b"fake")


@pytest.mark.requires_backend_interface(interface=RSABackend)
class TestRSAPEMSerialization(object):
    def test_password_length_limit(self):
        password = b"x" * 1024
        key = RSA_KEY_2048.private_key(backend)
        with pytest.raises(ValueError):
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password),
            )


class TestGOSTCertificate(object):
    def test_numeric_string_x509_name_entry(self):
        cert = _load_cert(
            os.path.join("x509", "e-trust.ru.der"),
            x509.load_der_x509_certificate,
            backend,
        )
        if backend._lib.CRYPTOGRAPHY_IS_LIBRESSL:
            with pytest.raises(ValueError) as exc:
                cert.subject

            # We assert on the message in this case because if the certificate
            # fails to load it will also raise a ValueError and this test could
            # erroneously pass.
            assert str(exc.value) == "Unsupported ASN1 string type. Type: 18"
        else:
            assert (
                cert.subject.get_attributes_for_oid(
                    x509.ObjectIdentifier("1.2.643.3.131.1.1")
                )[0].value
                == "007710474375"
            )


@pytest.mark.skipif(
    backend._lib.Cryptography_HAS_EVP_PKEY_DHX == 1,
    reason="Requires OpenSSL without EVP_PKEY_DHX (< 1.0.2)",
)
@pytest.mark.requires_backend_interface(interface=DHBackend)
class TestOpenSSLDHSerialization(object):
    @pytest.mark.parametrize(
        "vector",
        load_vectors_from_file(
            os.path.join("asymmetric", "DH", "RFC5114.txt"), load_nist_vectors
        ),
    )
    def test_dh_serialization_with_q_unsupported(self, backend, vector):
        parameters = dh.DHParameterNumbers(
            int(vector["p"], 16), int(vector["g"], 16), int(vector["q"], 16)
        )
        public = dh.DHPublicNumbers(int(vector["ystatcavs"], 16), parameters)
        private = dh.DHPrivateNumbers(int(vector["xstatcavs"], 16), public)
        private_key = private.private_key(backend)
        public_key = private_key.public_key()
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_SERIALIZATION):
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_SERIALIZATION):
            public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_SERIALIZATION):
            parameters.parameters(backend).parameter_bytes(
                serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3
            )

    @pytest.mark.parametrize(
        ("key_path", "loader_func"),
        [
            (
                os.path.join("asymmetric", "DH", "dhkey_rfc5114_2.pem"),
                serialization.load_pem_private_key,
            ),
            (
                os.path.join("asymmetric", "DH", "dhkey_rfc5114_2.der"),
                serialization.load_der_private_key,
            ),
        ],
    )
    def test_private_load_dhx_unsupported(
        self, key_path, loader_func, backend
    ):
        key_bytes = load_vectors_from_file(
            key_path, lambda pemfile: pemfile.read(), mode="rb"
        )
        with pytest.raises(ValueError):
            loader_func(key_bytes, None, backend)

    @pytest.mark.parametrize(
        ("key_path", "loader_func"),
        [
            (
                os.path.join("asymmetric", "DH", "dhpub_rfc5114_2.pem"),
                serialization.load_pem_public_key,
            ),
            (
                os.path.join("asymmetric", "DH", "dhpub_rfc5114_2.der"),
                serialization.load_der_public_key,
            ),
        ],
    )
    def test_public_load_dhx_unsupported(self, key_path, loader_func, backend):
        key_bytes = load_vectors_from_file(
            key_path, lambda pemfile: pemfile.read(), mode="rb"
        )
        with pytest.raises(ValueError):
            loader_func(key_bytes, backend)


def _obj2txt_limits_oid_size():
    """
    OBJ_obj2txt() refuses to translate an OBJECT IDENTIFIER whose encoding
    is longer than 586 bytes once the CVE-2023-2650 fix is present: upstream
    OpenSSL 1.1.1u, 3.0.9 and 3.1.1, and the OpenSSL 1.1.1i the wheels bundle,
    which is built with openssl_patches/CVE-2023-2650.patch.
    """
    if backend._lib.CRYPTOGRAPHY_IS_LIBRESSL:
        return False
    version = backend.openssl_version_number()
    return (
        version == 0x1010109F
        or 0x1010115F <= version < 0x30000000
        or 0x30000090 <= version < 0x30100000
        or version >= 0x30100010
    )


# 117 sub-identifiers of 2^32-1 (5 bytes each) after "1.2" (1 byte): exactly
# the 586 byte OID size OBJ_obj2txt still translates.
_LONGEST_TRANSLATED_OID = "1.2." + ".".join(["4294967295"] * 117)


class TestOpenSSLObj2Txt(object):
    """
    CVE-2023-2650 / GHSA-5cpq-8wj7-hf2v: OBJ_obj2txt() used to spend O(n^2)
    time translating gigantic OBJECT IDENTIFIER sub-identifiers.
    """

    def test_obj2txt_translates_586_byte_oid(self):
        obj = _txt2obj_gc(backend, _LONGEST_TRANSLATED_OID)
        assert _obj2txt(backend, obj) == _LONGEST_TRANSLATED_OID

    @pytest.mark.skipif(
        not _obj2txt_limits_oid_size(),
        reason="Requires OpenSSL with the CVE-2023-2650 fix",
    )
    def test_obj2txt_rejects_587_byte_oid(self):
        obj = _txt2obj_gc(backend, _LONGEST_TRANSLATED_OID + ".1")
        buf = backend._ffi.new("char[]", 8192)
        assert backend._lib.OBJ_obj2txt(buf, len(buf), obj, 1) == -1
        assert backend._ffi.string(buf) == b""

    @pytest.mark.skipif(
        not _obj2txt_limits_oid_size(),
        reason="Requires OpenSSL with the CVE-2023-2650 fix",
    )
    def test_obj2txt_rejects_gigantic_sub_identifier(self):
        obj = _txt2obj_gc(backend, "1.2.3." + "9" * 2000)
        assert backend._lib.OBJ_obj2txt(backend._ffi.NULL, 0, obj, 1) == -1

    @pytest.mark.skipif(
        not _obj2txt_limits_oid_size(),
        reason="Requires OpenSSL with the CVE-2023-2650 fix",
    )
    def test_certificate_policy_with_gigantic_oid(self):
        private_key = RSA_KEY_2048.private_key(backend)
        name = x509.Name(
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, "CVE-2023-2650")]
        )
        policy = x509.PolicyInformation(
            x509.ObjectIdentifier("1.2.3." + "9" * 2000), None
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private_key.public_key())
            .serial_number(1)
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2030, 1, 1))
            .add_extension(x509.CertificatePolicies([policy]), critical=False)
            .sign(private_key, hashes.SHA256(), backend)
        )
        parsed = x509.load_der_x509_certificate(
            cert.public_bytes(serialization.Encoding.DER), backend
        )
        with pytest.raises(InternalError):
            parsed.extensions


def _dh_check_limits_p_and_q():
    """
    DH_check() refuses an excessively large modulus p (CVE-2023-3446) and
    skips the q checks when q is not smaller than p (CVE-2023-3817) once
    both fixes are present: upstream OpenSSL 1.1.1v, 3.0.10 and 3.1.2, and
    the OpenSSL 1.1.1i the wheels bundle, which is built with
    openssl_patches/CVE-2023-3446.patch and
    openssl_patches/CVE-2023-3817.patch.
    """
    if backend._lib.CRYPTOGRAPHY_IS_LIBRESSL:
        return False
    version = backend.openssl_version_number()
    return (
        version == 0x1010109F
        or 0x1010116F <= version < 0x30000000
        or 0x300000A0 <= version < 0x30100000
        or version >= 0x30100020
    )


# DH_check() result flags from include/openssl/dh.h
_DH_CHECK_P_NOT_PRIME = 0x01
_DH_CHECK_INVALID_Q_VALUE = 0x20

# One bit over OPENSSL_DH_CHECK_MAX_MODULUS_BITS (32768).
_OVERSIZED_DH_MODULUS = (1 << 32768) + 1

# A q far larger than any DH modulus (and than P_1536).
_OVERSIZED_DH_Q = 1 << 100000


def _dh_check(p, g, q=None):
    parameters = dh.DHParameterNumbers(p, g, q).parameters(backend)
    codes = backend._ffi.new("int[]", 1)
    res = backend._lib.Cryptography_DH_check(parameters._dh_cdata, codes)
    errors = backend._consume_errors_with_text()
    return res, codes[0], errors


def _has_modulus_too_large_error(errors):
    return any(b"modulus too large" in err.reason_text for err in errors)


class TestOpenSSLDHCheck(object):
    """
    CVE-2023-3446 / CVE-2023-3817 (GHSA-jm77-qphf-c4w8): DH_check() spent
    excessive time checking DH keys or parameters with an oversized modulus
    p or an oversized q, so checking attacker-supplied values could cause a
    DoS.
    """

    def test_dh_check_valid_parameters_with_q(self):
        res, codes, _ = _dh_check(P_1536, 2, (P_1536 - 1) // 2)
        assert res == 1
        assert codes == 0

    def test_dh_check_still_checks_q_smaller_than_p(self):
        res, codes, _ = _dh_check(P_1536, 2, 3)
        assert res == 1
        assert codes == (
            backend._lib.DH_NOT_SUITABLE_GENERATOR | _DH_CHECK_INVALID_Q_VALUE
        )

    @pytest.mark.skipif(
        not _dh_check_limits_p_and_q(),
        reason="Requires OpenSSL with the CVE-2023-3446 fix",
    )
    @pytest.mark.parametrize(
        "q", [None, (1 << 32768) - 1], ids=["no_q", "oversized_q"]
    )
    def test_dh_check_rejects_oversized_modulus(self, q):
        res, codes, errors = _dh_check(_OVERSIZED_DH_MODULUS, 2, q)
        assert res == 0
        assert codes == _DH_CHECK_P_NOT_PRIME
        assert _has_modulus_too_large_error(errors)

    @pytest.mark.skipif(
        not _dh_check_limits_p_and_q(),
        reason="Requires OpenSSL with the CVE-2023-3446 fix",
    )
    def test_dh_parameters_supported_oversized_modulus(self):
        with pytest.raises(InternalError) as exc_info:
            backend.dh_parameters_supported(_OVERSIZED_DH_MODULUS, 2)
        assert _has_modulus_too_large_error(exc_info.value.err_code)

    @pytest.mark.skipif(
        not _dh_check_limits_p_and_q(),
        reason="Requires OpenSSL with the CVE-2023-3446 fix",
    )
    def test_dh_private_numbers_oversized_modulus(self):
        parameter_numbers = dh.DHParameterNumbers(_OVERSIZED_DH_MODULUS, 2)
        numbers = dh.DHPrivateNumbers(
            2, dh.DHPublicNumbers(4, parameter_numbers)
        )
        with pytest.raises(InternalError) as exc_info:
            numbers.private_key(backend)
        assert _has_modulus_too_large_error(exc_info.value.err_code)

    @pytest.mark.skipif(
        not _dh_check_limits_p_and_q(),
        reason="Requires OpenSSL with the CVE-2023-3817 fix",
    )
    @pytest.mark.parametrize(
        "q", [P_1536, _OVERSIZED_DH_Q], ids=["q_equals_p", "oversized_q"]
    )
    def test_dh_check_skips_q_not_smaller_than_p(self, q):
        res, codes, errors = _dh_check(P_1536, 2, q)
        assert res == 1
        assert codes == _DH_CHECK_INVALID_Q_VALUE
        assert errors == []

    @pytest.mark.skipif(
        not _dh_check_limits_p_and_q(),
        reason="Requires OpenSSL with the CVE-2023-3817 fix",
    )
    def test_dh_parameters_supported_oversized_q(self):
        assert not backend.dh_parameters_supported(P_1536, 2, _OVERSIZED_DH_Q)


def _pkcs7_verify_keeps_caller_indata():
    """
    PKCS7_verify() frees only the BIOs it set up itself, and never the
    caller's indata BIO, once the CVE-2026-45447 fix is present: the OpenSSL
    1.1.1i the wheels bundle is built with
    openssl_patches/CVE-2026-45447.patch.
    """
    if backend._lib.CRYPTOGRAPHY_IS_LIBRESSL:
        return False
    return backend.openssl_version_number() == 0x1010109F


# BIO_CLOSE from include/openssl/bio.h: BIO_free() closes the descriptor.
_BIO_CLOSE = 0x01

_PKCS7_CONTENT = b"CVE-2026-45447 detached content"


def _der_read_tlv(der, offset):
    """Return (tag, content start, content end) of the DER TLV at offset."""
    tag = der[offset]
    length = der[offset + 1]
    offset += 2
    if length & 0x80:
        num_bytes = length & 0x7F
        assert num_bytes != 0  # indefinite length is not DER
        length = int.from_bytes(der[offset : offset + num_bytes], "big")
        offset += num_bytes
    return tag, offset, offset + length


def _der_encode_tlv(tag, content):
    length = len(content)
    if length < 0x80:
        return bytes([tag, length]) + content
    encoded_length = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(encoded_length)]) + encoded_length + content


def _empty_digest_algorithms(der):
    """
    Rewrite a DER PKCS#7 SignedData ContentInfo so that its digestAlgorithms
    field is an empty SET. Every other field (the certificates and the
    signerInfos with their signatures) is left untouched: digestAlgorithms is
    not covered by any signature.
    """
    tag, content_start, _ = _der_read_tlv(der, 0)
    assert tag == 0x30  # ContentInfo SEQUENCE
    tag, _, oid_end = _der_read_tlv(der, content_start)
    assert tag == 0x06  # contentType OBJECT IDENTIFIER (signedData)
    tag, explicit_start, _ = _der_read_tlv(der, oid_end)
    assert tag == 0xA0  # content [0] EXPLICIT
    tag, signed_start, signed_end = _der_read_tlv(der, explicit_start)
    assert tag == 0x30  # SignedData SEQUENCE
    tag, _, version_end = _der_read_tlv(der, signed_start)
    assert tag == 0x02  # version INTEGER
    tag, algs_start, algs_end = _der_read_tlv(der, version_end)
    assert tag == 0x31  # digestAlgorithms SET OF AlgorithmIdentifier
    assert algs_end > algs_start
    signed_data = (
        der[signed_start:version_end] + b"\x31\x00" + der[algs_end:signed_end]
    )
    return _der_encode_tlv(
        0x30,
        der[content_start:oid_end]
        + _der_encode_tlv(0xA0, _der_encode_tlv(0x30, signed_data)),
    )


def _sign_detached_der(content):
    cert, key = _load_cert_key()
    sig = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(content)
        .add_signer(cert, key, hashes.SHA256())
        .sign(
            serialization.Encoding.DER,
            [pkcs7.PKCS7Options.DetachedSignature],
        )
    )
    return cert, sig


def _load_der_pkcs7(der):
    bio = backend._bytes_to_bio(der)
    p7 = backend._lib.d2i_PKCS7_bio(bio.bio, backend._ffi.NULL)
    backend.openssl_assert(p7 != backend._ffi.NULL)
    return backend._ffi.gc(p7, backend._lib.PKCS7_free)


def _x509_store(cert):
    store = backend._lib.X509_STORE_new()
    backend.openssl_assert(store != backend._ffi.NULL)
    store = backend._ffi.gc(store, backend._lib.X509_STORE_free)
    res = backend._lib.X509_STORE_add_cert(store, cert._x509)
    backend.openssl_assert(res == 1)
    return store


def _socket_is_open(sock):
    try:
        sock.getsockname()
    except OSError:
        return False
    return True


def _pkcs7_verify_socket_indata(p7, store, content):
    """
    Run PKCS7_verify() on a detached signature with a caller-owned indata BIO
    that is not a memory BIO: a datagram BIO, holding the detached content as
    a single datagram, that closes its socket when it is freed. Returns the
    PKCS7_verify() result, the OpenSSL errors it left and whether it freed
    the caller's indata BIO.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sender.sendto(content, sock.getsockname())
        finally:
            sender.close()
        readable, _, _ = select.select([sock], [], [], 10)
        assert readable == [sock]
        # Once the datagram has been read the next read fails, not blocks.
        sock.setblocking(False)
        indata = backend._lib.BIO_new_dgram(sock.fileno(), _BIO_CLOSE)
        backend.openssl_assert(indata != backend._ffi.NULL)
    except BaseException:
        sock.close()
        raise
    # The BIO owns the socket from here on and closes it in BIO_free().
    try:
        res = backend._lib.PKCS7_verify(
            p7, backend._ffi.NULL, store, indata, backend._ffi.NULL, 0
        )
        errors = backend._consume_errors()
        # A freed indata BIO has closed its socket. The BIO must not be
        # touched again then: that would be the use-after-free itself.
        indata_freed = not _socket_is_open(sock)
        if not indata_freed:
            backend._lib.BIO_free(indata)
    finally:
        sock.detach()
    return res, errors, indata_freed


class TestOpenSSLPKCS7VerifyEmptyDigestAlgorithms(object):
    """
    CVE-2026-45447: a PKCS#7 / S/MIME SignedData whose digestAlgorithms field
    is an empty SET made PKCS7_verify() free the caller's indata BIO, so the
    caller's later use of that BIO (e.g. BIO_free(indata)) was a
    use-after-free / double free.
    """

    def test_verify_genuine_signature_keeps_indata(self):
        cert, sig = _sign_detached_der(_PKCS7_CONTENT)
        res, _, indata_freed = _pkcs7_verify_socket_indata(
            _load_der_pkcs7(sig), _x509_store(cert), _PKCS7_CONTENT
        )
        assert res == 1
        assert not indata_freed

    @pytest.mark.skipif(
        not _pkcs7_verify_keeps_caller_indata(),
        reason="Requires OpenSSL with the CVE-2026-45447 fix",
    )
    def test_verify_empty_digest_algorithms_keeps_indata(self):
        cert, sig = _sign_detached_der(_PKCS7_CONTENT)
        p7 = _load_der_pkcs7(_empty_digest_algorithms(sig))
        res, errors, indata_freed = _pkcs7_verify_socket_indata(
            p7, _x509_store(cert), _PKCS7_CONTENT
        )
        assert not indata_freed
        # With no digest algorithm no digest is computed for the signer, so
        # its signature cannot be verified.
        assert res == 0
        assert errors != []

    @pytest.mark.skipif(
        not _pkcs7_verify_keeps_caller_indata(),
        reason="Requires OpenSSL with the CVE-2026-45447 fix",
    )
    def test_verify_empty_digest_algorithms_empty_mem_indata(self):
        # PKCS7_verify() uses a memory indata BIO directly, rather than a
        # read-only copy of it, when it holds no data.
        cert, sig = _sign_detached_der(_PKCS7_CONTENT)
        p7 = _load_der_pkcs7(_empty_digest_algorithms(sig))
        indata = backend._lib.BIO_new(backend._lib.BIO_s_mem())
        backend.openssl_assert(indata != backend._ffi.NULL)
        try:
            res = backend._lib.PKCS7_verify(
                p7,
                backend._ffi.NULL,
                _x509_store(cert),
                indata,
                backend._ffi.NULL,
                0,
            )
            errors = backend._consume_errors()
            assert res == 0
            assert errors != []
            # The caller's indata BIO is still live and usable.
            assert backend._lib.BIO_write(indata, b"still usable", 12) == 12
            buf = backend._ffi.new("char[]", 12)
            assert backend._lib.BIO_read(indata, buf, 12) == 12
            assert backend._ffi.buffer(buf)[:] == b"still usable"
        finally:
            assert backend._lib.BIO_free(indata) == 1
