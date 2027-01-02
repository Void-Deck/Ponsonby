# SPDX-License-Identifier: AGPL-3.0-only
"""A fictional ES256 WebAuthn credential for the installed HTTP rehearsal."""

from base64 import urlsafe_b64encode
from hashlib import sha256
import json
import secrets
import subprocess

from protocol import require


def b64(value):
    return urlsafe_b64encode(value).decode("ascii").rstrip("=")


def json_bytes(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def authenticator_data(relying_party, flags):
    return sha256(relying_party.encode("ascii")).digest() + bytes([flags]) + bytes(4)


class ApprovalPasskey:
    def __init__(self, path):
        self.path = path
        self.identifier = secrets.token_bytes(24)
        self.encoded_id = b64(self.identifier)
        self.openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(path))
        public_key = self.openssl("ec", "-in", str(path), "-pubout", "-conv_form", "uncompressed", "-outform", "DER")
        # DER SubjectPublicKeyInfo for an uncompressed P-256 point.
        prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
        require(public_key.startswith(prefix) and len(public_key) == len(prefix) + 64,
                "OpenSSL returned an unexpected P-256 public key")
        self.coordinates = public_key[len(prefix):]

    @staticmethod
    def openssl(*arguments, payload=None):
        result = subprocess.run(("openssl", *arguments), input=payload, capture_output=True, timeout=10, check=False)
        require(result.returncode == 0, "OpenSSL failed to prepare the fictional passkey evidence")
        return result.stdout

    @staticmethod
    def client_data(ceremony, challenge, origin):
        require(isinstance(challenge, str) and challenge, "the passkey challenge was missing")
        return json_bytes({"type": ceremony, "challenge": challenge, "origin": origin, "crossOrigin": False})

    def registration(self, relying_party, challenge, origin):
        data = authenticator_data(relying_party, 0x45)
        # None attestation with a zero AAGUID and an ES256 COSE EC2 public key.
        cose = b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + self.coordinates[:32]
        cose += b"\x22\x58\x20" + self.coordinates[32:]
        attested = data + bytes(16) + len(self.identifier).to_bytes(2, "big") + self.identifier + cose
        attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" + bytes([len(attested)]) + attested
        return {
            "credentialId": self.encoded_id,
            "clientDataJSON": b64(self.client_data("webauthn.create", challenge, origin)),
            "attestationObject": b64(attestation),
        }

    def assertion(self, relying_party, challenge, origin):
        client = self.client_data("webauthn.get", challenge, origin)
        data = authenticator_data(relying_party, 0x05)
        signature = self.openssl("dgst", "-sha256", "-sign", str(self.path), payload=data + sha256(client).digest())
        return {
            "credentialId": self.encoded_id,
            "clientDataJSON": b64(client),
            "authenticatorData": b64(data),
            "signature": b64(signature),
        }
