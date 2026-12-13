"""Keep WebSentry requests inside the explicitly selected target origin."""

from urllib.parse import urljoin, urlsplit, urlunsplit, unquote


def origin(url):
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError("The target must be an http:// or https:// URL with a hostname")
    if parts.username or parts.password:
        raise ValueError("Usernames and passwords are not allowed inside target URLs")
    try:
        port = parts.port if parts.port is not None else (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        raise ValueError("Invalid port in URL") from None
    return (parts.scheme.lower(), parts.hostname.lower().rstrip("."), port)


def safe_display_url(url):
    """Avoid showing sensitive query parameters or fragments in reports."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "[query hidden]" if parts.query else "", ""))


def resolve(target, path, allowed_paths=None):
    """Resolve a URL, then verify scheme, hostname, port and allowed path."""
    result = urljoin(target, path)
    if origin(result) != origin(target):
        raise ValueError("Request blocked: destination is outside the target origin")
    parts = urlsplit(result)
    decoded_path = unquote(parts.path or "/")
    # Reject ambiguous paths before requests or the server can normalize them.
    # Residual percent escapes could be decoded again by an upstream server.
    if ("\\" in decoded_path or "%" in decoded_path
            or any(ord(character) < 32 or ord(character) == 127 for character in decoded_path)
            or any(segment in (".", "..") for segment in decoded_path.split("/"))):
        raise ValueError("Request blocked: ambiguous or unsafe path encoding")
    if not decoded_path.startswith("/"):
        raise ValueError("Request blocked: invalid path")
    if allowed_paths:
        valid = any(
            prefix == "/" or decoded_path == prefix.rstrip("/")
            or decoded_path.startswith(prefix.rstrip("/") + "/")
            for prefix in allowed_paths
        )
        if not valid:
            raise ValueError("Request blocked: path outside approved scope")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
