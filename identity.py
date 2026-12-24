"""One self-signed Ed25519 leaf per node. Trust comes only from local pins."""

import datetime as dt
import hashlib
import ipaddress
import os
from pathlib import Path
import ssl
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALPN = "meshdns/1"


def issue(directory):
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key, cert = directory / "node.key", directory / "node.crt"
    if not key.exists() and not cert.exists():
        private = Ed25519PrivateKey.generate()
        now = dt.datetime.now(dt.timezone.utc)
        name = x509.Name(
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, os.urandom(16).hex())]
        )
        leaf = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=730))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .sign(private, None)
        )
        with os.fdopen(
            os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
        ) as f:
            f.write(
                private.private_bytes(
                    ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
                )
            )
        cert.write_bytes(leaf.public_bytes(ser.Encoding.PEM))
    if not key.is_file() or not cert.is_file() or key.stat().st_mode & 0o077:
        raise ValueError("Incomplete identity or unsafe node.key permissions")
    return key, cert


def fingerprint(leaf):
    return hashlib.sha256(leaf.public_bytes(ser.Encoding.DER)).hexdigest()


class Trust:
    def __init__(self, directory, trust):
        key, cert = issue(directory)
        self.private = ser.load_pem_private_key(key.read_bytes(), None)
        leaf = x509.load_pem_x509_certificate(cert.read_bytes())
        self.id = fingerprint(leaf)
        self.expires = leaf.not_valid_after_utc.isoformat()
        self.by_host = {}
        self.by_id = {}
        self.client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.client.check_hostname = (
            False  # exact DER pin checked before sending application data
        )
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server.num_tickets = 0
        for ctx in (self.client, self.server):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_cert_chain(cert, key)
            ctx.set_alpn_protocols([ALPN])
        for path in sorted(Path(trust).glob("*.crt")):
            ip, port = path.stem.split("_")
            if str(ipaddress.IPv4Address(ip)) != ip or not 1 <= int(port) <= 65535:
                raise ValueError(f"Bad address in {path}")
            host = f"{ip}:{int(port)}"
            (pin,) = x509.load_pem_x509_certificates(path.read_bytes())
            ident = fingerprint(pin)
            if ident in self.by_id or ident == self.id or host in self.by_host:
                raise ValueError(f"Duplicate pin: {path}")
            if (
                not isinstance(pin.public_key(), Ed25519PublicKey)
                or pin.extensions.get_extension_for_class(
                    x509.BasicConstraints
                ).value.ca
            ):
                raise ValueError(f"Expected Ed25519 leaf: {path}")
            self.by_host[host] = pin
            self.by_id[ident] = host
            for ctx in (self.server, self.client):
                ctx.load_verify_locations(
                    cadata=pin.public_bytes(ser.Encoding.PEM).decode()
                )

    def check(self, sock, expected=None):
        host = self.by_id.get(
            hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()
        )
        if (
            not host
            or (expected and host != expected)
            or sock.selected_alpn_protocol() != ALPN
        ):
            raise ssl.SSLError("Untrusted endpoint or protocol")
        return host
