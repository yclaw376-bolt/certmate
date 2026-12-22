"""The private certificate authority: keys, issuing, revocation lists, reading certificates."""
import datetime as dt
import ipaddress
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .errors import AppError

KEY_TYPES = {
    "rsa-2048": "RSA 2048", "rsa-3072": "RSA 3072", "rsa-4096": "RSA 4096",
    "ecdsa-p256": "ECDSA P-256", "ecdsa-p384": "ECDSA P-384",
}
CA_DAYS = 3650
MAX_DAYS = 1825
REASONS = {
    "unspecified": "Unspecified", "key_compromise": "Key compromise", "superseded": "Superseded",
    "cessation_of_operation": "No longer in use", "affiliation_changed": "Affiliation changed",
}
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


def _utc(ts: int) -> dt.datetime:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc)


def new_key(key_type: str):
    if key_type == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if key_type == "ecdsa-p384":
        return ec.generate_private_key(ec.SECP384R1())
    if key_type in KEY_TYPES:
        return rsa.generate_private_key(public_exponent=65537, key_size=int(key_type[4:]))
    raise AppError("Choose one of these key types: " + ", ".join(KEY_TYPES) + ".")


def key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def normal_name(text: str) -> str:
    """A DNS name or IP address in its standard form, or an error that says what's wrong."""
    text = text.strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    bare = text.rstrip(".").lower()
    wildcard = bare.startswith("*.")
    if wildcard:
        bare = bare[2:]
    try:
        bare = bare.encode("idna").decode() if not bare.isascii() else bare
    except UnicodeError:
        bare = ""
    labels = bare.split(".")
    numeric = labels[-1].isdigit()
    if not bare or len(bare) > 253 or numeric or not all(_LABEL.fullmatch(p) for p in labels) or (wildcard and len(labels) < 2):
        raise AppError(f"“{text[:80]}” isn't a valid DNS name or IP address.")
    return ("*." if wildcard else "") + bare


def is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def _general_name(name: str):
    return x509.IPAddress(ipaddress.ip_address(name)) if is_ip(name) else x509.DNSName(name)


def create_ca(name: str, now: int):
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_utc(now - 300)).not_valid_after(_utc(now + CA_DAYS * 86400))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA384())
    )
    return cert, key


def _usage(**on):
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{n: on.get(n, False) for n in names})


def issue(ca_cert, ca_key, common_name: str, sans: list[str], key_type: str, usage: str,
          not_before: int, not_after: int):
    if _utc(not_after) > ca_cert.not_valid_after_utc:
        raise AppError("The certificate would outlive the private CA that signs it. Choose fewer days.")
    key = new_key(key_type)
    purpose = ExtendedKeyUsageOID.CLIENT_AUTH if usage == "client" else ExtendedKeyUsageOID.SERVER_AUTH
    issuer_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_utc(not_before)).not_valid_after(_utc(not_after))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(digital_signature=True, key_encipherment=key_type.startswith("rsa")), critical=True)
        .add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski), critical=False)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([_general_name(n) for n in sans]), critical=False)
    return builder.sign(ca_key, hashes.SHA384()), key


def build_crl(ca_cert, ca_key, revoked, now: int) -> x509.CertificateRevocationList:
    builder = (
        x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
        .last_update(_utc(now)).next_update(_utc(now + 7 * 86400))
        .add_extension(x509.CRLNumber(now), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
    )
    for row in revoked:
        entry = x509.RevokedCertificateBuilder().serial_number(int(row["serial"], 16)).revocation_date(_utc(row["revoked_at"]))
        if row["reason"] != "unspecified":
            entry = entry.add_extension(x509.CRLReason(x509.ReasonFlags[row["reason"]]), critical=False)
        builder = builder.add_revoked_certificate(entry.build())
    return builder.sign(ca_key, hashes.SHA384())


def pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _common_name(name: x509.Name) -> str:
    found = name.get_attributes_for_oid(NameOID.COMMON_NAME) or name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return str(found[0].value) if found else name.rfc4514_string()


def describe(cert: x509.Certificate) -> dict:
    """What the pages and the API show about any certificate, ours or found elsewhere."""
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(n.value) for n in names if isinstance(n, (x509.DNSName, x509.IPAddress))]
    except (x509.ExtensionNotFound, ValueError):
        sans = []
    try:
        public = cert.public_key()
    except Exception:  # an algorithm this library can't read is still worth listing
        public = None
    strength, quantum = "acceptable", True
    if isinstance(public, rsa.RSAPublicKey):
        label = f"RSA {public.key_size}"
        strength = "weak" if public.key_size < 2048 else "modern" if public.key_size >= 3072 else "acceptable"
    elif isinstance(public, ec.EllipticCurvePublicKey):
        label = f"ECDSA {public.curve.name}"
        strength = "weak" if public.curve.key_size < 256 else "modern" if public.curve.key_size > 256 else "acceptable"
    elif isinstance(public, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        label, strength = "Ed25519" if isinstance(public, ed25519.Ed25519PublicKey) else "Ed448", "modern"
    elif isinstance(public, dsa.DSAPublicKey):
        label, strength = f"DSA {public.key_size}", "weak"
    else:
        label, quantum = "Unknown", False
    try:
        algorithm = cert.signature_hash_algorithm
    except Exception:  # unknown signature algorithm
        algorithm = None
    if algorithm is not None and algorithm.name in ("md5", "sha1"):
        strength = "weak"
    return {
        "subject": _common_name(cert.subject) if cert.subject.rdns else (sans[0] if sans else "(no name)"),
        "issuer": _common_name(cert.issuer), "sans": sans, "key": label, "strength": strength,
        "quantum_vulnerable": quantum, "serial": format(cert.serial_number, "x"),
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "not_before": int(cert.not_valid_before_utc.timestamp()),
        "not_after": int(cert.not_valid_after_utc.timestamp()),
    }
