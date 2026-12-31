"""Makes the server's own https certificate.

A small certificate authority signs one certificate and its private key is then
thrown away, so the ca.crt that techs install on phones can never be used to
vouch for any other site.
"""
import datetime as dt, ipaddress, socket, ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .common import Settings, private_file


def local_addresses() -> list[str]:
    ips = {"127.0.0.1"}
    try:
        ips |= {i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))  # sends nothing; just picks the main network card
            ips.add(s.getsockname()[0])
    except OSError:
        pass
    return sorted(ips)


def make_context(s: Settings) -> ssl.SSLContext | None:
    if not s.https:
        return None
    cert, key = s.cert_file, s.key_file
    if not cert:
        cert, key = _automatic(s)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key or None)
    return ctx


def _automatic(s: Settings):
    d = s.data
    cert_p, key_p, ca_p = d / "server.crt", d / "server.key", d / "ca.crt"
    now = dt.datetime.now(dt.timezone.utc)
    if cert_p.exists() and key_p.exists():
        have = x509.load_pem_x509_certificate(cert_p.read_bytes())
        san = have.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = {str(n.value) for n in san}
        # Only names asked for in settings force a new certificate: phones would have to trust it again.
        if have.not_valid_after_utc > now + dt.timedelta(days=14) and set(s.extra_names) <= names:
            return str(cert_p), str(key_p)

    names = list(dict.fromkeys(s.extra_names + local_addresses() + [socket.gethostname(), "localhost"]))
    san = []
    for n in names:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            try:
                san.append(x509.DNSName(n))
            except ValueError:
                print(f"Skipping {n!r}: not a usable name for the certificate")
    end = now + dt.timedelta(days=800)  # iPhones refuse anything over 825 days
    ca_key, srv_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FieldLink office server")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(end)
          .add_extension(x509.BasicConstraints(True, 0), True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    srv = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FieldLink")]))
           .issuer_name(ca_name).public_key(srv_key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(end)
           .add_extension(x509.BasicConstraints(False, None), True)
           .add_extension(x509.SubjectAlternativeName(san), False)
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
           .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
           .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), False)
           .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    private_file(key_p, srv_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cert_p.write_bytes(srv.public_bytes(pem) + ca.public_bytes(pem))
    ca_p.write_bytes(ca.public_bytes(pem))
    return str(cert_p), str(key_p)
