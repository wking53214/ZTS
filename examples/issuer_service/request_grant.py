"""The application's side: ask the issuer for a grant. Standard library only.

    grant = request_grant("https://issuer.example:8443", token, release_id="rel-42", scope="tenant-1/ops-report",
                          text=report, identity=signed_identity_fields, cafile="issuer-ca.pem")

The text is hashed here and only the hash is sent. A refusal raises with the issuer's reason code.
"""

from __future__ import annotations

import base64
import hashlib
import json
import ssl
import urllib.error
import urllib.request


class GrantRefused(RuntimeError):
    pass


def request_grant(url: str, token: str, *, release_id: str, scope: str, text: str, identity: dict,
                  cafile: str | None = None, timeout: float = 10.0) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("the issuer URL must be https")
    body = {"release_id": release_id, "scope": scope, "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "identity": identity}
    ask = urllib.request.Request(url.rstrip("/") + "/v1/grant", data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cafile)))
    try:
        with opener.open(ask, timeout=timeout) as answer:
            return base64.b64decode(json.loads(answer.read(65536))["grant"], validate=True)
    except urllib.error.HTTPError as exc:
        raise GrantRefused(exc.read(200).decode("ascii", "replace")) from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send the token somewhere else."""

    def redirect_request(self, *args, **kwargs):
        return None
