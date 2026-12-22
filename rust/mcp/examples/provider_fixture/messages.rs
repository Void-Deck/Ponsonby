// SPDX-License-Identifier: AGPL-3.0-only

#[derive(Clone, Copy)]
pub struct Fixture {
    name: &'static str,
    pub stage: &'static str,
    pub flag: &'static str,
    pub expected: Option<&'static str>,
    pub preview: bool,
    // Complete MIME header and body with LF for readability in the fixture.
    mime: &'static str,
    body: &'static str,
}

impl Fixture {
    pub fn subject(&self) -> String {
        format!("Synthetic {} provider message", self.name)
    }

    pub fn message(&self) -> String {
        format!(
            "From: sender@fixture.invalid\nTo: reader@fixture.invalid\n\
             Date: Sun, 22 Nov 2026 12:00:00 +0000\nSubject: {}\n\
             Message-ID: <{}@fixture.invalid>\nMIME-Version: 1.0\n{}\n\n{}",
            self.subject(),
            self.name,
            self.mime,
            self.body,
        )
        .replace('\n', "\r\n")
    }
}

pub fn plain(name: &'static str, body: &'static str, flag: &'static str) -> Fixture {
    Fixture {
        name,
        stage: "IMAP_BODY_PLAIN",
        flag,
        expected: Some(body),
        preview: true,
        mime: "Content-Type: text/plain; charset=us-ascii\nContent-Transfer-Encoding: 7bit",
        body,
    }
}

pub fn fixtures(section: &'static str) -> [Fixture; 9] {
    let alternative = Fixture {
        name: "top-level-alternative-trailing-separator",
        stage: "IMAP_BODY_ALTERNATIVE",
        flag: "\\Flagged",
        expected: Some("Top-level plain alternative."),
        preview: false,
        mime: "Content-Type: multipart/alternative; boundary=\"top-alternative\"; ",
        body: r#"--top-alternative
Content-Type: text/plain; charset=us-ascii

Top-level plain alternative.
--top-alternative
Content-Type: text/html; charset=us-ascii

<p>Top-level HTML alternative marker.</p>
--top-alternative--"#,
    };
    [
        plain("plain", "A plain provider message.", "\\Flagged"),
        plain("section", section, "\\Answered"),
        Fixture {
            name: "html-quoted-printable",
            stage: "IMAP_BODY_HTML",
            flag: "\\Flagged",
            expected: Some("Café & tea.\n\nOpen details."),
            preview: false,
            mime: "Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: quoted-printable",
            body: r#"<p>Caf=C3=A9 =
&amp; tea.</p>
<style>.filtered { display: none }</style>
<span class=3D"filtered">hidden class marker</span>
<span aria-hidden=3D"true">hidden ARIA marker</span>
<span style=3D"visibility: hidden">hidden inline marker</span>
<img src=3D"https://tracker.invalid/pixel" alt=3D"image marker">
<p><a href=3D"https://tracker.invalid/path">Open details</a>.</p>"#,
        },
        alternative,
        Fixture {
            name: "escaped-alternative-parameter",
            stage: "IMAP_BODY_ALTERNATIVE_PARAMETER",
            mime: r#"Content-Type: multipart/alternative; boundary="top-alternative"; x-label="Pier; Sign \"A\""; "#,
            ..alternative
        },
        Fixture {
            name: "flowed-alternative",
            stage: "IMAP_BODY_FLOWED",
            flag: "\\Flagged",
            expected: Some("Flowed paragraph.\r\nSecond hard line."),
            preview: false,
            mime: r#"Content-Type: multipart/alternative; boundary="flowed-alt""#,
            body: r#"--flowed-alt
Content-Type: text/plain; charset=us-ascii; format=flowed; delsp=yes
Content-Transfer-Encoding: quoted-printable

Flowed=20para=20
graph.
Second hard line.
--flowed-alt
Content-Type: text/html; charset=us-ascii

<p>HTML alternative marker.</p>
--flowed-alt--"#,
        },
        Fixture {
            name: "mixed-alternative",
            stage: "IMAP_BODY_MIXED",
            flag: "\\Seen",
            expected: Some("Preferred plain alternative."),
            preview: false,
            mime: r#"Content-Type: multipart/mixed; boundary="mixed""#,
            body: r#"--mixed
Content-Type: text/plain; charset=us-ascii
Content-Disposition: attachment; filename="notes.txt"

Plain attachment marker.
--mixed
Content-Type: multipart/alternative; boundary="alternative"

--alternative
Content-Type: text/plain; charset=us-ascii
Content-Disposition: inline

Preferred plain alternative.
--alternative
Content-Type: text/html; charset=us-ascii

<p>HTML alternative marker.</p>
--alternative--
--mixed
Content-Type: message/rfc822

From: forwarded@fixture.invalid
To: reader@fixture.invalid
Subject: Synthetic forwarded message
Date: Sun, 22 Nov 2026 11:00:00 +0000
Content-Type: text/plain; charset=us-ascii

Forwarded body marker.
--mixed--"#,
        },
        Fixture {
            name: "mixed-related-html",
            stage: "IMAP_BODY_RELATED",
            flag: "\\Answered",
            expected: Some("Related HTML root.\n\nFirst\nSecond"),
            preview: false,
            mime: r#"Content-Type: multipart/mixed; boundary="envelope""#,
            body: r#"--envelope
Content-Type: text/plain; charset=us-ascii
Content-Disposition: attachment; filename="decoy.txt"

Text attachment marker.
--envelope
Content-Type: multipart/related; boundary="related"; type="text/html";
 start="<root@fixture.invalid>"

--related
Content-Type: image/gif
Content-ID: <image@fixture.invalid>
Content-Disposition: inline
Content-Transfer-Encoding: base64

R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==
--related
Content-Type: text/html; charset=us-ascii
Content-ID: <secondary@fixture.invalid>

<p>Non-root related HTML marker.</p>
--related
Content-Type: text/html; charset=us-ascii
Content-ID: <root@fixture.invalid>

<p>Related HTML root.</p><img src="cid:image@fixture.invalid" alt="image marker">
<ul><li>First</li><li>Second</li></ul>
--related--
--envelope--"#,
        },
        Fixture {
            name: "attachments-only",
            stage: "IMAP_BODY_ATTACHMENTS",
            flag: "\\Draft",
            expected: None,
            preview: false,
            mime: r#"Content-Type: multipart/mixed; boundary="attachments""#,
            body: r#"--attachments
Content-Type: text/plain; charset=us-ascii
Content-Disposition: attachment; filename="text.txt"

Text attachment marker.
--attachments
Content-Type: text/html; charset=us-ascii
Content-Disposition: attachment; filename="page.html"

<p>HTML attachment marker.</p>
--attachments--"#,
        },
    ]
}
