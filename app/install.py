"""Everything for putting FieldLink on a phone: the Android app, the iPhone profile and what the install page needs."""
import hashlib, ipaddress, json, plistlib, re, struct, uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .tls import local_addresses
from .visitor import through_proxy

HERE = Path(__file__).parent
APK = HERE / "fieldlink.apk"
APK_VERSION = 3  # versionCode in android/AndroidManifest.xml: phones with an older app are told to update
ENTRY, PADDING, MAGIC = 0x464C4E4B, 0x42726577, b"APK Sig Block 42"


def fingerprint(s, req=None) -> str:
    """The server certificate the Android app should trust. Empty when a real certificate or a tunnel does that job."""
    p = s.data / "server.crt"
    if not s.https or s.cert_file or not p.exists() or (req is not None and through_proxy(req)):
        return ""
    return hashlib.sha256(x509.load_pem_x509_certificate(p.read_bytes()).public_bytes(Encoding.DER)).hexdigest()


def server_address(req) -> str:
    """The address phones should use: the one this page was opened on, unless that only means "this computer"."""
    host = req.host if re.fullmatch(r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]{1,253})(:\d{1,5})?", req.host or "") else ""
    name, port = re.sub(r":\d+$", "", host), (re.search(r":\d+$", host) or [""])[0]
    if name in ("", "localhost", "[::1]") or name.startswith("127."):
        name = next((ip for ip in local_addresses() if not ip.startswith("127.")), name or "localhost")
        port = port or f":{req.app['sv'].s.port}"
    # Behind a tunnel or proxy the browser speaks https although we only see http.
    way = "https" if req.scheme == "https" or req.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https" else "http"
    return f"{way}://{name}{port}"


def apk_for(address: str, pin: str) -> bytes:
    """The signed app with this server's address added to its signing block.

    Android checks everything in an APK except unknown entries in that block, so the signature stays valid.
    android/.../ApkConfig.java reads the entry back.
    """
    apk = APK.read_bytes()
    end = apk.rfind(b"PK\5\6")
    directory = struct.unpack_from("<I", apk, end + 16)[0]
    size = struct.unpack_from("<Q", apk, directory - 24)[0]
    if apk[directory - 16:directory] != MAGIC:
        raise ValueError("The app file isn't signed.")
    start, pairs, at = directory - size - 8, b"", directory - size
    while at < directory - 24:
        length, id = struct.unpack_from("<QI", apk, at)
        if id not in (ENTRY, PADDING):
            pairs += apk[at:at + 8 + length]
        at += 8 + length
    value = f"{address}\n{pin}".encode()
    pairs += struct.pack("<QI", len(value) + 4, ENTRY) + value
    gap = -(len(pairs) + 32 + 12) % 4096  # Android likes the block to fill whole pages
    pairs += struct.pack("<QI", gap + 4, PADDING) + bytes(gap)
    whole = struct.pack("<Q", len(pairs) + 24)
    tail = bytearray(apk[end:])
    struct.pack_into("<I", tail, 16, start + 8 + len(pairs) + 24)
    return apk[:start] + whole + pairs + whole + MAGIC + apk[directory:end] + bytes(tail)


def iphone_profile(s, address: str, req=None) -> bytes:
    """An icon on the home screen and, with it, trust in this server's own certificate."""
    make = lambda kind: str(uuid.uuid5(uuid.NAMESPACE_URL, f"fieldlink/{kind}/{address}")).upper()
    parts = [{
        "PayloadType": "com.apple.webClip.managed", "PayloadVersion": 1, "PayloadIdentifier": "app.fieldlink.office.icon", "PayloadUUID": make("icon"),
        "PayloadDisplayName": "FieldLink icon", "Label": "FieldLink", "URL": address + "/", "Icon": (HERE / "static/icon-180.png").read_bytes(),
        "FullScreen": True, "IsRemovable": True, "Precomposed": True}]
    ca = s.data / "ca.crt"
    if fingerprint(s, req) and ca.exists():
        parts.append({
            "PayloadType": "com.apple.security.root", "PayloadVersion": 1, "PayloadIdentifier": "app.fieldlink.office.certificate", "PayloadUUID": make("certificate"),
            "PayloadDisplayName": "FieldLink office server", "PayloadCertificateFileName": "fieldlink-ca.crt",
            "PayloadContent": x509.load_pem_x509_certificate(ca.read_bytes()).public_bytes(Encoding.DER)})
    return plistlib.dumps({
        "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "app.fieldlink.office", "PayloadUUID": make("profile"),
        "PayloadDisplayName": "FieldLink", "PayloadOrganization": "Your office", "PayloadRemovalDisallowed": False,
        "PayloadDescription": f"Puts FieldLink on your home screen and lets this iPhone trust your office server at {address}.", "PayloadContent": parts})


def qr(text: str) -> bytes:
    import io, segno
    out = io.BytesIO()
    segno.make(text, error="m").save(out, kind="svg", scale=8, border=3, dark="#000", light="#fff")
    return out.getvalue()
