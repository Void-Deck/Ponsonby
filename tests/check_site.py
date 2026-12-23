#!/usr/bin/env python3
"""Check the published file and the visible source-preview contract."""

from html.parser import HTMLParser
from pathlib import Path
import re
import stat
from urllib.parse import unquote, urlsplit


REPOSITORY = "https://github.com/Void-Deck/Ponsonby"
VOID_TAGS = set("area base br col embed hr img input link meta param source track wbr".split())
FORBIDDEN_TAGS = set("base script form iframe frame frameset fencedframe embed object portal".split())
INERT_TAGS = set("head template noscript script style".split())
ASSET_ATTRIBUTES = set("src srcset background poster manifest imagesrcset".split())
SVG_PAINT_ATTRIBUTES = set("clip-path cursor fill filter marker-end marker-mid marker-start mask stroke".split())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_css(source):
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)

    def unescape(match):
        number, literal = match.groups()
        if number is None:
            return literal
        codepoint = int(number, 16)
        return chr(codepoint) if 0 < codepoint <= 0x10FFFF else "\ufffd"

    source = re.sub(r"\\([\da-fA-F]{1,6})(?:\r\n|[ \t\r\n\f])?|\\([^\r\n])", unescape, source)
    require(not re.search(r"@import\b", source, re.I), "CSS imports another resource")
    require(not re.search(r"\b(?:-webkit-)?image-set\s*\(", source, re.I),
            "CSS image-set can implicitly load assets")
    for match in re.finditer(r"\burl\s*\(\s*(['\"]?)(.*?)\1\s*\)", source, re.I | re.S):
        require(match.group(2).strip().lower().startswith(("data:", "#")),
                "CSS depends on another resource")


class Site(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.anchors = set()
        self.links = []
        self.visible_text = []
        self.style = []

    def handle_starttag(self, tag, pairs):
        attributes = {name: value or "" for name, value in pairs}
        require(tag not in FORBIDDEN_TAGS, f"<{tag}> violates the static page contract")
        require(not any(name.startswith("on") for name in attributes), "inline script handler")
        require(not ({"ping", "srcdoc", "attributionsrc"} & attributes.keys()),
                "interactive tracking or embedded document attribute")
        require(tag != "meta" or attributes.get("http-equiv", "").strip().lower() != "refresh",
                "automatic redirect")
        check_css(attributes.get("style", ""))
        for name in SVG_PAINT_ATTRIBUTES & attributes.keys():
            check_css(attributes[name])

        for name in ASSET_ATTRIBUTES & attributes.keys():
            value = attributes[name].strip().lower()
            require(name not in {"srcset", "imagesrcset"} and value.startswith(("data:", "#")),
                    f"<{tag}> depends on another resource through {name}")

        declared_hidden = (
            "hidden" in attributes or attributes.get("aria-hidden", "").lower() == "true"
            or re.search(r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)\b",
                         attributes.get("style", ""), re.I)
        )
        hidden = bool(declared_hidden or tag in INERT_TAGS or (self.stack and self.stack[-1][1]))
        for name in ("href", "xlink:href"):
            if name not in attributes:
                continue
            value = attributes[name].strip()
            if tag in {"a", "area"}:
                require(urlsplit(value).scheme in {"", "http", "https", "mailto"},
                        "navigation has an executable or unsupported scheme")
                self.links.append([value, [], hidden])
            elif tag == "link" and attributes.get("rel", "").lower() == "canonical":
                continue
            else:
                require(value.lower().startswith(("data:", "#")),
                        f"<{tag}> depends on another resource through {name}")

        anchor = attributes.get("id") or (attributes.get("name") if tag == "a" else "")
        if anchor:
            self.anchors.add(anchor)
        link = self.links[-1] if tag == "a" and "href" in attributes else None
        if link and not hidden:
            link[1].append(attributes.get("aria-label", ""))
        if tag not in VOID_TAGS:
            self.stack.append((tag, hidden, link))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "style":
            check_css("".join(self.style))
            self.style.clear()
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                break

    def handle_data(self, data):
        if self.stack and self.stack[-1][0] == "style":
            self.style.append(data)
        if self.stack and self.stack[-1][1]:
            return
        self.visible_text.append(data)
        for _, _, link in self.stack:
            if link is not None:
                link[1].append(data)


def check_site():
    directory = Path("site")
    index = directory / "index.html"
    require(stat.S_ISDIR(directory.lstat().st_mode), "site must be a regular directory")
    require({entry.name for entry in directory.iterdir()} <= {"index.html", "README.md"},
            "site source directory contains an unexpected file")
    require(stat.S_ISREG(index.lstat().st_mode), "index.html must be a regular file")

    page = Site()
    page.feed(index.read_text(encoding="utf-8"))
    page.close()
    check_css("".join(page.style))
    require(any(url.rstrip("/") == REPOSITORY and "".join(label).strip() and not hidden
                for url, label, hidden in page.links), "missing visible link to the Ponsonby repository")

    fragments = set()
    for url, _, _ in page.links:
        target = urlsplit(url)
        same_page = target.path in {"", ".", "./", "index.html", "./index.html", "/Ponsonby/",
                                   "/Ponsonby/index.html"}
        if not target.scheme and not target.netloc and same_page and target.fragment:
            fragments.add(unquote(target.fragment))
    require(fragments, "missing in-page navigation")
    require(fragments <= page.anchors, "missing anchor targets: " + ", ".join(sorted(fragments - page.anchors)))

    body = " ".join(" ".join(page.visible_text).lower().split())
    require(re.search(r"\bsource[ -]preview\b", body), "missing source-preview disclosure")
    require(re.search(r"\b(?:first[- ]time|initial|onboarding|setup)\b", body)
            and re.search(r"\b(?:container images?|public images?|registry)\b", body)
            and re.search(r"\b(?:pending|planned|unavailable|private|not yet|not included|not available|coming soon)\b", body),
            "missing first-time setup or image availability limits")
    require(re.search(r"\b(?:privacy|private|permissions?|access)\b", body)
            and re.search(r"\b(?:model|provider|client)\b", body)
            and re.search(r"\b(?:receive|read|see|share|sharing|expose|exposure|reach)\w*\b", body),
            "missing client or model privacy disclosure")


if __name__ == "__main__":
    try:
        check_site()
    except (OSError, ValueError) as error:
        raise SystemExit(f"Site check failed: {error}") from error
    print("Site source-preview contract passed.")
