import base64

from tls_fingerprint import cert

CERT = base64.b64decode(
    "MIICBjCCAW+gAwIBAgIUX8ilJZVrWPIk36FEd4xQXPaxFXwwDQYJKoZIhvcNAQELBQAwLjELMAkG"
    + "A1UEBhMCVVMxDTALBgNVBAoMBFRlc3QxEDAOBgNVBAMMB2V4YW1wbGUwHhcNMjYxMjEzMDU1NDEw"
    + "WhcNMjYxMjE0MDU1NDEwWjAuMQswCQYDVQQGEwJVUzENMAsGA1UECgwEVGVzdDEQMA4GA1UEAwwH"
    + "ZXhhbXBsZTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAsI8bt40FRktRWwXOwDZyXMbWRyg1"
    + "w5KWR34SEmoIu3YV/7t2ISZCABPtb3tBR+1RwoBmO84x7rsZPZrzha4t9aVDOvHUmJ6ttiUyLM35"
    + "F/xMC+cmMXj0UXkm08p/OlSRO2F1B1DuHON1IjHIXR3mLKj5BKiqvnBW0l2clZnB8MkCAwEAAaMh"
    + "MB8wHQYDVR0OBBYEFPjcfCpRPOGvOqAHVhAWz3FordErMA0GCSqGSIb3DQEBCwUAA4GBAEKHAWw5"
    + "bhEyZLJPQzpT2inAWLG8Y4O2E3aYF1c2Ny1q8rWQdhItX+GzBlyDYmghdA9Ca15Nl9aPNjPIWtji"
    + "UbkiJVrhG5ttXr91QP97otfeBZWkPWCL0ME0e+avdB+8VPtqBBYF/5V5/+hJBgV5EIKzwLwo2N1l"
    + "AbYueRpsHbQL"
)


def test_ja4x_real_certificate():
    value = cert.ja4x(CERT)
    assert value is not None
    parts = value.split("_")
    assert len(parts) == 3
    assert all(len(part) == 12 for part in parts)


def test_ja4x_invalid_input():
    assert cert.ja4x(b"") is None
    assert cert.ja4x(b"not a cert") is None


def test_certificate_chain_empty():
    assert cert.certificate_chain(b"") == []


def test_certificate_chain_truncated():
    assert cert.certificate_chain(b"\x00") == []


def test_certificate_chain_roundtrip():
    cert_len = len(CERT).to_bytes(3, "big")
    entry = cert_len + CERT + b"\x00\x00"
    certs_len = len(entry).to_bytes(3, "big")
    message = certs_len + entry
    handshake = b"" + len(message).to_bytes(3, "big") + message
    record = b"" + len(handshake).to_bytes(2, "big") + handshake
    chain = cert.certificate_chain(record)
    assert len(chain) == 1
    assert chain[0] == CERT
    assert cert.ja4x(chain[0]) is not None
