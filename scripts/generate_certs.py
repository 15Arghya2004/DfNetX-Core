"""
scripts/generate_certs.py

Automates local generation of self-signed SSL/TLS certificates for the Wazuh enterprise stack.
Generates CA, Indexer, Dashboard, and Manager certificate files using Python Cryptography.
"""
import os
import datetime
import ipaddress
import shutil
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

CERT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "config", "wazuh_indexer_ssl_certs"))

def generate_private_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

def save_key(key, filename):
    filepath = os.path.join(CERT_DIR, filename)
    with open(filepath, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    print(f"Saved Key: {filepath}")

def save_cert(cert, filename):
    filepath = os.path.join(CERT_DIR, filename)
    with open(filepath, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"Saved Cert: {filepath}")

def main():
    os.makedirs(CERT_DIR, exist_ok=True)
    print(f"Generating certificates in: {CERT_DIR}")

    # 1. Generate Root CA key and cert
    ca_key = generate_private_key()
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Jose"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wazuh CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Wazuh Root CA"),
    ])
    ca_cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        ca_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True
    ).sign(ca_key, hashes.SHA256())

    save_key(ca_key, "root-ca.key")
    save_cert(ca_cert, "root-ca.pem")

    # 2. Generate signed node certificates
    def generate_node_cert(node_name):
        print(f"Generating cert for {node_name}...")
        node_key = generate_private_key()
        
        node_subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "San Jose"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wazuh"),
            x509.NameAttribute(NameOID.COMMON_NAME, node_name),
        ])
        
        san = x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.DNSName(node_name),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ])
        
        node_cert = x509.CertificateBuilder().subject_name(
            node_subject
        ).issuer_name(
            subject
        ).public_key(
            node_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1095)
        ).add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        ).add_extension(
            san, critical=False
        ).sign(ca_key, hashes.SHA256())
        
        save_key(node_key, f"{node_name}-key.pem")
        save_cert(node_cert, f"{node_name}.pem")

    generate_node_cert("wazuh.indexer")
    generate_node_cert("wazuh.dashboard")
    generate_node_cert("wazuh.manager")

    # Create manager key copy with standard filename
    shutil.copy(os.path.join(CERT_DIR, "wazuh.manager-key.pem"), os.path.join(CERT_DIR, "wazuh.manager.key"))

    # 3. Generate admin cert
    print("Generating cert for admin...")
    admin_key = generate_private_key()
    admin_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Jose"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Wazuh"),
        x509.NameAttribute(NameOID.COMMON_NAME, "admin"),
    ])
    admin_cert = x509.CertificateBuilder().subject_name(
        admin_subject
    ).issuer_name(
        subject
    ).public_key(
        admin_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1095)
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True
    ).sign(ca_key, hashes.SHA256())

    save_key(admin_key, "admin-key.pem")
    save_cert(admin_cert, "admin.pem")

    print("[SUCCESS] All TLS certificates successfully generated via python cryptography!")

if __name__ == "__main__":
    main()
