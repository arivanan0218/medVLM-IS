"""
multipart_parser.py
===================
Stateless utility — stdlib multipart/form-data parser.

No singleton needed: pure function with no side effects.
"""


def parse(body: bytes, content_type: str) -> dict:
    """
    Parse a multipart/form-data *body* and return ``{field_name: bytes}``.

    Parameters
    ----------
    body         : raw request body bytes
    content_type : value of the Content-Type header (must contain ``boundary=``)

    Raises
    ------
    ValueError — missing boundary or malformed body.
    """
    boundary_prefix = "boundary="
    idx = content_type.find(boundary_prefix)
    if idx == -1:
        raise ValueError("No boundary in Content-Type.")

    boundary_val = content_type[idx + len(boundary_prefix):].strip()
    # Some browsers/clients wrap the boundary in quotes — strip them
    if boundary_val.startswith('"') and boundary_val.endswith('"'):
        boundary_val = boundary_val[1:-1]
    boundary = ("--" + boundary_val).encode()

    parts: dict = {}
    for seg in body.split(boundary)[1:]:
        if seg in (b"--\r\n", b"--", b"") or seg.startswith(b"--"):
            continue

        header_end = seg.find(b"\r\n\r\n")
        if header_end == -1:
            continue

        headers_raw = seg[:header_end].decode(errors="replace")
        content = seg[header_end + 4:]
        if content.endswith(b"\r\n"):
            content = content[:-2]

        name = _extract_field_name(headers_raw)
        if name:
            parts[name] = content

    return parts


def _extract_field_name(headers_raw: str) -> str | None:
    for line in headers_raw.split("\r\n"):
        if "Content-Disposition" in line and "name=" in line:
            for part in line.split(";"):
                part = part.strip()
                if part.startswith("name="):
                    return part[5:].strip('"')
    return None
