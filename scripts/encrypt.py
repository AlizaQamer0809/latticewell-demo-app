"""Encrypts patient notes and signs export files for the Acme Clinic API.

Needs: pip install cryptography
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def encrypt_note(note: str) -> bytes:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return private_key.public_key().encrypt(note.encode(), oaep)


def sign_export(data: bytes) -> bytes:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    return signing_key.sign(data, ec.ECDSA(hashes.SHA256()))


if __name__ == "__main__":
    print(len(encrypt_note("Patient 42: follow-up in two weeks")), "bytes encrypted")
    print(len(sign_export(b"export.csv")), "byte signature")
