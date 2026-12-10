import argparse
import ipaddress
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def address(host):
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def create_cert(directory, hosts=()):
    cert_file = directory / "cert.pem"
    key_file = directory / "key.pem"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Monitoring server")])
    now = datetime.now(timezone.utc)
    names = [address(host) for host in ["localhost", "127.0.0.1", *hosts]]
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(key, hashes.SHA256()))
    with open(key_file, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
        file.write(key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    with cert_file.open("xb") as file:
        file.write(cert.public_bytes(serialization.Encoding.PEM))


def main():
    parser = argparse.ArgumentParser(description="Create a TLS certificate for the monitoring server")
    parser.add_argument("hosts", nargs="*", help="Additional server DNS names or IP addresses")
    args = parser.parse_args()
    if Path("cert.pem").exists() or Path("key.pem").exists():
        parser.error("cert.pem or key.pem already exists")
    create_cert(Path.cwd(), args.hosts)


if __name__ == "__main__":
    main()
