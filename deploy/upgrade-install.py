"""Read the protected address override and authenticate the Compose layout."""

import hashlib
import os
import stat

from mcp_address_override import MCP_ADDRESS_KEYS, MCP_ADDRESS_OVERRIDE, parse_mcp_address_override



def read_mcp_address_override(output):
    # Only interpret the literal address. Never load operator YAML into Compose:
    # includes, interpolation and service changes are outside an image upgrade.
    for alternate in ("compose.override.yml", "docker-compose.override.yaml", "docker-compose.override.yml"):
        if os.path.lexists(output / alternate):
            raise ValueError
    try:
        fd = os.open(output / MCP_ADDRESS_OVERRIDE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        # Compose joins source filenames with commas in its container labels.
        if "," in str(output) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError
        data = stream.read(8193)
        if len(data) > 8192:
            raise ValueError
    return parse_mcp_address_override(data)


def mark_release(compose, layout_digest):
    checksum = hashlib.sha256(compose).hexdigest()
    return f"# Ponsonby layout {layout_digest}\n# Ponsonby compose {checksum}\n".encode("ascii") + compose
