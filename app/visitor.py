"""Who is really on the other end when a Cloudflare tunnel (or another proxy on this server) sits in between."""

HERE = ("127.0.0.1", "::1")


def through_proxy(req) -> bool:
    return "Cf-Ray" in req.headers or "X-Forwarded-Proto" in req.headers


def address(req) -> str:
    """The visitor's own address. Only a proxy on this same machine is believed."""
    if req.remote in HERE and through_proxy(req):
        return (req.headers.get("Cf-Connecting-Ip") or req.headers.get("X-Forwarded-For", "").split(",")[0]).strip()[:45] or req.remote
    return req.remote


def unprotected(req, s) -> bool:
    """Came through Cloudflare without Cloudflare Access in front: the whole internet could reach the login page."""
    return s.tunnel_needs_access and "Cf-Ray" in req.headers and not req.headers.get("Cf-Access-Jwt-Assertion")


UNPROTECTED = ("FieldLink is closed on this address, because Cloudflare Access isn't protecting it yet. "
               "Add an Access application for this address in Cloudflare Zero Trust, then reload.")
