from __future__ import annotations

import re


_RESPONSE_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def _split_hashcat_uri(uri: str) -> tuple[str, str, str] | None:
    """
    Split a digest URI into hashcat's prefix/resource/suffix fields while
    preserving its exact colon separators.
    """
    if not uri:
        return None
    if len(uri) <= 246:
        return "", uri, ""

    colon_positions = [index for index, char in enumerate(uri) if char == ":"]

    for position in colon_positions:
        prefix = uri[:position]
        resource = uri[position + 1:]
        if len(prefix) <= 245 and 1 <= len(resource) <= 246:
            return prefix, resource, ""

    for first_index, first_position in enumerate(colon_positions):
        prefix = uri[:first_position]
        if len(prefix) > 245:
            continue
        for second_position in colon_positions[first_index + 1:]:
            resource = uri[first_position + 1:second_position]
            suffix = uri[second_position + 1:]
            if (
                1 <= len(resource) <= 246
                and len(suffix) <= 245
            ):
                return prefix, resource, suffix

    return None


def build_hashcat_digest_line(
    *,
    username: str,
    realm: str,
    nonce: str,
    method: str,
    uri: str,
    response: str,
    qop: str | None = None,
    nc: str | None = None,
    cnonce: str | None = None,
    algorithm: str = "MD5",
) -> str | None:
    """
    Build a hashcat `-m 11400` (`$sip$`) line for a captured Digest challenge.

    Works for any protocol using RFC 2069/2617 Digest MD5 (HTTP, RTSP, SIP,
    ONVIF, ...). Returns None when the captured algorithm or fields cannot be
    represented by hashcat mode 11400.
    """
    algorithm_name = (algorithm or "MD5").strip().lower()
    if algorithm_name == "md5":
        directive = "MD5"
    elif algorithm_name == "md5-sess":
        directive = "MD5-sess"
    else:
        return None

    qop_token = ""
    if qop:
        qop_token = qop.split(",")[0].strip().lower()
        if qop_token not in ("auth", "auth-int"):
            return None
        if not cnonce or not nc:
            return None

    if not method or not nonce or not response:
        return None
    if not _RESPONSE_RE.fullmatch(response.strip()):
        return None
    if len(username) > 116 or len(realm) > 116 or len(method) > 246:
        return None

    split_uri = _split_hashcat_uri(uri)
    if split_uri is None:
        return None
    uri_prefix, uri_resource, uri_suffix = split_uri

    tokens = [
        "",  # unused by hashcat mode 11400
        "",  # unused by hashcat mode 11400
        username,
        realm,
        method,
        uri_prefix,
        uri_resource,
        uri_suffix,
        nonce,
        cnonce or "",
        nc or "",
        qop_token,
        directive,
        response.strip().lower(),
    ]
    return "$sip$*" + "*".join(tokens)
