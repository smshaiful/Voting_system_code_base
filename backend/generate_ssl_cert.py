import os
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import ipaddress


def generate_self_signed_cert(cert_path='cert.pem', key_path='key.pem', days=365):
    """Generates a self-signed X.509 SSL certificate and private key for local HTTPS."""
    if os.path.exists(cert_path) and os.path.exists(key_path):
        print(f"SSL certificate already exists at {cert_path} and {key_path}")
        return cert_path, key_path

    # Generate private key
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # Subject and Issuer
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Dhaka"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Smart E-Voting System"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])

    # Subject Alternative Names (SAN) for localhost and local IPs
    alt_names = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        x509.IPAddress(ipaddress.IPv4Address("0.0.0.0")),
    ]

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName(alt_names),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    # Write private key
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # Write certificate
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"Generated self-signed SSL certificate: {cert_path}")
    print(f"Generated SSL private key: {key_path}")
    return cert_path, key_path


if __name__ == '__main__':
    base_dir = os.path.dirname(os.path.abspath(__file__))
    c_path = os.path.join(base_dir, 'cert.pem')
    k_path = os.path.join(base_dir, 'key.pem')
    generate_self_signed_cert(c_path, k_path)
