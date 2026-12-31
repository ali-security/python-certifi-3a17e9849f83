import hashlib
import os
import ssl
import unittest

import certifi


# Roots that were removed from Mozilla's trust store and must not be trusted
# by certifi, keyed by subject common name and mapped to the SHA-256
# fingerprint of the DER-encoded certificate.
# See https://nvd.nist.gov/vuln/detail/CVE-2023-37920 (e-Tugra),
# https://nvd.nist.gov/vuln/detail/CVE-2024-39689 (GLOBALTRUST) and
# https://nvd.nist.gov/vuln/detail/CVE-2026-144304 (emSign ECC Root CA - G3).
DISTRUSTED_ROOTS = {
    "E-Tugra Certification Authority": (
        "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c"
    ),
    "E-Tugra Global Root CA RSA v3": (
        "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2"
    ),
    "E-Tugra Global Root CA ECC v3": (
        "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13"
    ),
    "Hongkong Post Root CA 1": (
        "f9e67d336c51002ac054c632022d66dda2e7e3fff10ad061ed31d8bbb410cfb2"
    ),
    "GLOBALTRUST 2020": (
        "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a"
    ),
    "emSign ECC Root CA - G3": (
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
    ),
}


def _trusted_ca_certs(binary_form: bool) -> list:
    # Load the bundle exactly as a TLS client would and return the trust
    # anchors it ends up with.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=certifi.where())
    return context.get_ca_certs(binary_form=binary_form)


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_distrusted_roots_not_trusted(self) -> None:
        trusted = _trusted_ca_certs(binary_form=True)
        assert trusted
        fingerprints = {hashlib.sha256(der).hexdigest() for der in trusted}
        found = sorted(
            name
            for name, fingerprint in DISTRUSTED_ROOTS.items()
            if fingerprint in fingerprints
        )
        assert found == [], found

    def test_distrusted_roots_not_in_subjects(self) -> None:
        common_names = set()
        for cert in _trusted_ca_certs(binary_form=False):
            for rdn in cert["subject"]:
                for key, value in rdn:
                    if key == "commonName":
                        common_names.add(value)
        assert common_names
        found = sorted(name for name in DISTRUSTED_ROOTS if name in common_names)
        assert found == [], found
