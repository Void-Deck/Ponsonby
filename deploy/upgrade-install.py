"""Validate the protected address override and authenticate the Compose layout."""
import hashlib


class UpgradeError(Exception):
    pass


MCP_ADDRESS_OVERRIDE = "compose.override.yaml"
MCP_ADDRESS_KEYS = ("services", "mcp", "networks", "mcp-clients", "ipv4_address")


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


def parse_mcp_address_override(data):
    source = data.decode("utf-8").replace("\r\n", "\n")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]", source):
        raise ValueError
    if source.lstrip().startswith("{"):
        try:
            value = json.loads(source, object_pairs_hook=unique_metadata_fields)
        except RecursionError as error:
            raise ValueError from error
        for key in MCP_ADDRESS_KEYS:
            if not isinstance(value, dict) or value.keys() != {key}:
                raise ValueError
            value = value[key]
    else:
        lines = []
        for line in source.split("\n"):
            content = re.sub(r"(?:^|[ \t]+)#.*$", "", line).rstrip(" \t")
            if content:
                lines.append(content)
        if lines[:1] == ["---"]:
            lines = lines[1:]
        if len(lines) != len(MCP_ADDRESS_KEYS):
            raise ValueError
        previous_indent = -1
        for index, (key, line) in enumerate(zip(MCP_ADDRESS_KEYS, lines)):
            match = re.fullmatch(r"( *)(['\"]?)" + re.escape(key) + r"\2:(.*)", line)
            if not match or len(match[1]) <= previous_indent or (index == 0 and match[1]):
                raise ValueError
            previous_indent = len(match[1])
            tail = match[3]
            if key != "ipv4_address" and tail:
                raise ValueError
        scalar = re.fullmatch(r"[ \t]+(['\"]?)([0-9.]+)\1", tail)
        if not scalar:
            raise ValueError
        value = scalar[2]
    if not isinstance(value, str):
        raise ValueError
    address = ipaddress.IPv4Address(value)
    if not any(address in ipaddress.IPv4Network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError
    return str(address)


def mark_release(compose, layout_digest):
    checksum = hashlib.sha256(compose).hexdigest()
    return f"# Ponsonby layout {layout_digest}\n# Ponsonby compose {checksum}\n".encode("ascii") + compose
