// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::protocol::{Revision, UnsupportedRevision};

const DIRECT_REVISIONS: [(Revision, &str); 3] = [
    (Revision::March2025, "2025-03-26"),
    (Revision::June2025, "2025-06-18"),
    (Revision::November2025, "2025-11-25"),
];

#[test]
fn revisions_have_exact_wire_spellings() {
    for &(revision, expected_spelling) in &DIRECT_REVISIONS {
        let spelling: &'static str = revision.as_str();
        assert_eq!(spelling, expected_spelling, "{revision:?}");
    }
}

#[test]
fn initialize_selects_each_supported_proposal() {
    for (expected, proposal) in DIRECT_REVISIONS {
        assert_eq!(Revision::initialize(proposal), expected, "{proposal}");
    }
}

#[test]
fn initialize_selects_november_for_an_unknown_proposal() {
    for proposal in ["2099-12-31", "experimental"] {
        assert_eq!(Revision::initialize(proposal), Revision::November2025);
    }
}

#[test]
fn subsequent_defaults_to_march_when_the_header_is_absent() {
    assert_eq!(Revision::subsequent(None), Ok(Revision::March2025));
}

#[test]
fn subsequent_selects_each_explicit_supported_header() {
    for (expected, header) in DIRECT_REVISIONS {
        assert_eq!(Revision::subsequent(Some(header)), Ok(expected), "{header}");
    }
}

#[test]
fn subsequent_rejects_explicit_values_outside_the_direct_revision_set() {
    for header in [
        "",
        " ",
        "2025-03-27",
        "2025-6-18",
        "2099-12-31",
        "2025-03-26, 2025-06-18",
        "2025-11-25,2025-11-25",
        " 2025-03-26",
        "2025-06-18 ",
        "\t2025-11-25\t",
    ] {
        assert_eq!(
            Revision::subsequent(Some(header)),
            Err(UnsupportedRevision),
            "{header:?}"
        );
    }
}

#[test]
fn unsupported_revision_diagnostics_omit_the_explicit_header() {
    let header = "synthetic-unrecognized-protocol";
    let error = Revision::subsequent(Some(header)).expect_err("unsupported header");
    let diagnostic: &dyn std::error::Error = &error;

    assert!(!diagnostic.to_string().contains(header));
    assert!(!format!("{diagnostic:?}").contains(header));
}
