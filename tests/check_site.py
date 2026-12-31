#!/usr/bin/env python3
"""Check the published file and the visible release contract."""

from html.parser import HTMLParser
from pathlib import Path
import re
import stat
from urllib.parse import unquote, urlsplit


REPOSITORY = "https://github.com/Void-Deck/Ponsonby"
GUIDED_INSTALL = "setup/README.md"
UPGRADE_GUIDE = f"{GUIDED_INSTALL}#upgrade-to-v032-over-ssh"
SOURCE_GUIDE = "deploy/first_install/README.md"
NOTIFICATIONS_GUIDE = "deploy/notifications.md"
CURRENT_RELEASE = r"\bv0\.3\.2\b(?![.-]\w)"
PREVIOUS_STABLE = r"\bv?0\.2\.[01]\b(?![.-]\w)"
OLD_RELEASE = r"\b(?:v?0\.1\.0-)?rc\.3\b"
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



def check_release_links(page):
    visible_destinations = {url for url, label, hidden in page.links
                            if not hidden and "".join(label).strip()}
    visible_links = {url.split("#", 1)[0].rstrip("/") for url in visible_destinations}
    require(REPOSITORY in visible_links, "missing visible link to the Ponsonby repository")
    require(f"{REPOSITORY}/releases" in visible_links, "missing visible link to GitHub Releases")
    require(f"{REPOSITORY}/blob/main/{UPGRADE_GUIDE}" in visible_destinations,
            "missing visible link to the v0.3.2 SSH upgrade guide")
    guides = {
        GUIDED_INSTALL: {f"{REPOSITORY}/blob/main/{GUIDED_INSTALL}"},
        SOURCE_GUIDE: {
            f"{REPOSITORY}/blob/main/{SOURCE_GUIDE}",
            f"{REPOSITORY}/tree/main/{Path(SOURCE_GUIDE).parent.as_posix()}",
        },
        NOTIFICATIONS_GUIDE: {f"{REPOSITORY}/blob/main/{NOTIFICATIONS_GUIDE}"},
    }
    for guide, destinations in guides.items():
        require(bool(visible_links & destinations), f"missing visible link to {guide}")
        require(Path(guide).is_file(), f"linked guide is missing from source: {guide}")


def check_install_disclosure(sentences):
    installer = r"\bponsonby-setup\b"
    checksums = r"\bsha256sums\b"
    verify = r"\b(?:verify|check|compare|validate|confirm|sha256sum)\b"
    wait = r"\b(?:wait|until|only after|only when|once|when|after)\b"
    publication = r"\b(?:appear\w*|publish\w*|available|listed|posted|uploaded)\b"
    both_files = r"\bboth (?:release )?(?:files|assets)\b"
    latest_release = r"\blatest (?:available )?release\b"
    use = r"\b(?:before|then)\b[^.!?]*\b(?:run|use|install|execute)\w*\b"
    available_now = (
        r"\b(?:(?:now|already|currently) available|available (?:now|today)|"
        r"(?:can|may) now download|download now)\b"
    )
    verification_waiver = (
        r"\b(?:never need|no need|need not|don.t need|do not need|optional|"
        r"not (?:required|necessary|needed|mandatory)|skip(?:ping)?|without)\b"
    )
    negative_verification = (
        r"\b(?:do not|don[’']t|never|must not|should not)\s+(?:\w+ly\s+)?"
        rf"(?:{verify}|use (?:the )?{checksums})"
    )
    all_copy = " ".join(sentences)
    require(re.search(installer, all_copy), "missing the ponsonby-setup installer name")
    require(re.search(checksums, all_copy), "missing the SHA256SUMS checksum file name")

    waits_for_files = False
    verifies_before_use = False
    for sentence in sentences:
        names_both_files = re.search(installer, sentence) and re.search(checksums, sentence)
        mentions_release_files = names_both_files or re.search(both_files, sentence)
        mentions_release_files = mentions_release_files or (
            re.search(r"\binstaller\b", sentence) and re.search(r"\bchecksums?\b", sentence)
        )
        unqualified_availability = re.search(r"\b(?:are|is) available\b", sentence) and not re.search(
            wait, sentence
        )
        claims_availability = re.search(available_now, sentence) or unqualified_availability
        require(not (mentions_release_files and claims_availability),
                "page claims the installer and checksum are already available")

        concerns_verification = re.search(checksums, sentence) or re.search(
            r"\b(?:verify|verification|checksum|sha256sum)\w*\b", sentence
        )
        require(not (re.search(negative_verification, sentence)
                     or (concerns_verification and re.search(verification_waiver, sentence))),
                "page waives installer checksum verification")

        if (mentions_release_files and re.search(CURRENT_RELEASE, sentence)
                and not re.search(latest_release, sentence)
                and re.search(wait, sentence) and re.search(publication, sentence)):
            waits_for_files = True
        if re.search(checksums, sentence) and re.search(verify, sentence) and re.search(use, sentence):
            verifies_before_use = True

    require(waits_for_files, "missing instructions to wait for both v0.3.2 installer files")
    require(verifies_before_use, "missing instructions to verify the installer with SHA256SUMS before use")


def check_release(body, links):
    require(re.search(CURRENT_RELEASE, body), "missing visible v0.3.2 version")
    require(not re.search(r"\bsource[\s-]+preview\b", body), "page still presents a source preview")
    sentences = re.split(r"(?<=[.!?])\s+", body)
    check_install_disclosure(sentences)

    install_direction = r"\b(?:install|default|recommended|latest|current|download|use|pull)\b"
    historical = r"\b(?:earlier|older|previous|historical|superseded)\b"
    for sentence in sentences:
        if re.search(historical, sentence):
            continue
        require(not re.search(PREVIOUS_STABLE, sentence),
                "page presents v0.2.0 or v0.2.1 without historical context")
        if re.search(OLD_RELEASE, sentence):
            require(not re.search(install_direction, sentence), "page still directs readers to rc.3")

    # The site can ship before the release tag and its assets become available.
    pending_release = re.compile(r"/releases/(?:tag|download)/v?0\.3\.2(?=/|\?|#|$)")
    latest_download = re.compile(r"/releases/latest/download(?:/|\?|#|$)")
    previous_stable_release = re.compile(r"/releases/(?:tag|download)/v?0\.2\.[01](?=/|\?|#|$)")
    stale_release = re.compile(rf"/releases/(?:tag|download)/{OLD_RELEASE}(?=/|\?|#|$)")
    for url, label, hidden in links:
        destination = unquote(url.lower())
        require(not (pending_release.search(destination) or latest_download.search(destination)),
                "link requires the pending v0.3.2 release or direct download")
        if not hidden and previous_stable_release.search(destination):
            link_text = " ".join(label).lower()
            require(re.search(historical, link_text) and not re.search(install_direction, link_text),
                    "link still directs readers to v0.2.0 or v0.2.1")
        if not hidden and stale_release.search(destination):
            require(not re.search(install_direction, " ".join(label).lower()),
                    "install link still points to rc.3")

    capabilities = {
        "mail": r"\b(?:e-?mail|inbox|messages?)\b",
        "tasks": r"\btasks?\b",
        "appointments": r"\b(?:appointments?|calendar events?)\b",
        "notifications": r"\b(?:notifications?|alerts?|reminders?)\b",
    }
    for capability, label in capabilities.items():
        require(re.search(label, body), f"missing product capability: {capability}")

    prerequisites = {
        "Linux AMD64": r"\b(?:amd64|x86[-_ ]64)\b",
        "Docker Compose": r"\bdocker(?: engine)?(?: with)? compose\b",
        "Traefik": r"\btraefik\b",
        "Mailcow": r"\bmailcow\b",
    }
    require(re.search(r"\blinux\b", body), "missing Linux setup requirement")
    for prerequisite, label in prerequisites.items():
        require(re.search(label, body), f"missing setup requirement: {prerequisite}")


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
    check_release_links(page)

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
    check_release(body, page.links)
    require(re.search(r"\b(?:privacy|private|permissions?|access)\b", body)
            and re.search(r"\b(?:model|provider|client)\b", body)
            and re.search(r"\b(?:receive|read|see|share|sharing|expose|exposure|reach)\w*\b", body),
            "missing client or model privacy disclosure")


if __name__ == "__main__":
    try:
        check_site()
    except (OSError, ValueError) as error:
        raise SystemExit(f"Site check failed: {error}") from error
    print("Site release contract passed.")
