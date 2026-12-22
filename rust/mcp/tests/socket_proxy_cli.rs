// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::OsString;

use ponsonby_mcp::socket_proxy::target_path;

const DOCKERFILE: &str = include_str!("../../packaging/socket-proxy.Dockerfile");
const BASE: &str =
    "debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b";
const ENTRYPOINT: &str = "/opt/ponsonby/socket-proxy";

#[test]
fn rejects_missing_empty_relative_and_extra_arguments() {
    for (case, args) in [
        ("missing", &[][..]),
        ("empty", &[""][..]),
        ("relative", &["private fixture.sock"][..]),
        (
            "extra",
            &["/private-fixture/first.sock", "/private-fixture/extra.sock"][..],
        ),
    ] {
        assert!(
            target_path(args.iter().copied().map(OsString::from)).is_none(),
            "{case}",
        );
    }
}

#[cfg(unix)]
#[test]
fn preserves_native_bytes_in_an_absolute_path_and_refuses_a_relative_path() {
    use std::os::unix::ffi::OsStringExt;

    let absolute = OsString::from_vec(b"/private fixture/socket-\xff.sock".to_vec());
    let selected = target_path([absolute.clone()]).expect("absolute native path");
    assert_eq!(selected.as_os_str(), absolute.as_os_str());

    let relative = OsString::from_vec(b"private-fixture-\xff.sock".to_vec());
    assert!(target_path([relative]).is_none());
}

#[test]
fn packages_distinct_unprivileged_socket_proxy_targets() {
    let stages = docker_stages();
    let mcp = stage_lineage(&stages, "mcp");
    let sign_in = stage_lineage(&stages, "sign-in");
    let shared = mcp.last().expect("MCP base stage");
    assert!(
        std::ptr::eq(*shared, *sign_in.last().expect("sign-in base stage")),
        "both targets must use the same checked base stage",
    );
    assert_amd64_guard(shared);

    for (target, lineage, user, socket) in [
        ("mcp", mcp, "62074:62071", "/run/ponsonby-ingress/mcp.sock"),
        (
            "sign-in",
            sign_in,
            "62072:62072",
            "/run/ponsonby-sign-in/oauth.sock",
        ),
    ] {
        assert_eq!(effective(&lineage, "USER"), user);
        assert_eq!(exec_form(effective(&lineage, "ENTRYPOINT")), [ENTRYPOINT]);
        assert_eq!(exec_form(effective(&lineage, "CMD")), [socket]);

        let instructions = lineage.iter().flat_map(|stage| &stage.instructions);
        let mut copies = Vec::new();
        for &(name, value) in instructions {
            assert!(
                !name.eq_ignore_ascii_case("VOLUME") && !name.eq_ignore_ascii_case("ADD"),
                "{target} stage declares {name}",
            );
            if name.eq_ignore_ascii_case("COPY") {
                copies.push(value);
            }
        }
        assert_eq!(copies.len(), 1, "{target} must copy only the proxy");
        assert_proxy_copy(copies[0]);
    }
}

fn assert_amd64_guard(shared: &DockerStage) {
    let copy = shared
        .instructions
        .iter()
        .position(|(name, _)| name.eq_ignore_ascii_case("COPY"))
        .expect("the shared stage must install the proxy");
    assert!(
        shared.instructions[..copy].iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("RUN")
                && matches!(
                    *value,
                    r#"test "$(dpkg --print-architecture)" = amd64"#
                        | r#"test "$(dpkg --print-architecture)" = "amd64""#
                        | r#"test "$(dpkg --print-architecture)" = 'amd64'"#
                )
        }),
        "the shared stage must check dpkg architecture before installing the proxy",
    );
}

struct DockerStage {
    name: Option<&'static str>,
    base: &'static str,
    instructions: Vec<(&'static str, &'static str)>,
}

fn docker_stages() -> Vec<DockerStage> {
    let mut stages: Vec<DockerStage> = Vec::new();
    for line in DOCKERFILE.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once(char::is_whitespace)
            .expect("Docker instruction");
        let value = value.trim_start();
        if name.eq_ignore_ascii_case("FROM") {
            let fields: Vec<_> = value
                .split_whitespace()
                .skip_while(|field| field.starts_with("--platform="))
                .collect();
            let (base, name) = match fields.as_slice() {
                [base] => (*base, None),
                [base, alias, name] if alias.eq_ignore_ascii_case("AS") => (*base, Some(*name)),
                _ => panic!("unexpected FROM instruction"),
            };
            stages.push(DockerStage {
                name,
                base,
                instructions: Vec::new(),
            });
        } else if let Some(stage) = stages.last_mut() {
            stage.instructions.push((name, value));
        }
    }
    stages
}

fn stage_lineage<'a>(mut stages: &'a [DockerStage], mut name: &str) -> Vec<&'a DockerStage> {
    let mut lineage = Vec::new();
    loop {
        let stage_index = stages
            .iter()
            .position(|stage| {
                stage
                    .name
                    .is_some_and(|alias| alias.eq_ignore_ascii_case(name))
            })
            .unwrap_or_else(|| panic!("missing Docker stage or pinned base {name}"));
        let stage = &stages[stage_index];
        lineage.push(stage);
        if stage.base == BASE {
            return lineage;
        }
        name = stage.base;
        stages = &stages[..stage_index];
    }
}

fn effective(lineage: &[&DockerStage], name: &str) -> &'static str {
    for stage in lineage {
        if let Some((_, value)) = stage
            .instructions
            .iter()
            .rev()
            .find(|(instruction, _)| instruction.eq_ignore_ascii_case(name))
        {
            return value;
        }
        if name == "CMD"
            && stage
                .instructions
                .iter()
                .any(|(instruction, _)| instruction.eq_ignore_ascii_case("ENTRYPOINT"))
        {
            break;
        }
    }
    panic!("Docker target requires {name}");
}

fn exec_form(value: &str) -> Vec<String> {
    serde_json::from_str(value).expect("Docker exec-form argument array")
}

fn assert_proxy_copy(mut value: &str) {
    while value.starts_with("--") {
        let (flag, remaining) = value
            .split_once(char::is_whitespace)
            .expect("COPY argument");
        assert!(
            !flag.starts_with("--from="),
            "COPY must use the staged context"
        );
        if let Some(mode) = flag.strip_prefix("--chmod=") {
            assert!(matches!(mode, "0555" | "555"), "wrong mode for proxy");
        }
        value = remaining.trim_start();
    }
    let paths: Vec<String> = if value.starts_with('[') {
        exec_form(value)
    } else {
        value.split_whitespace().map(str::to_owned).collect()
    };
    let [source, destination] = paths.as_slice() else {
        panic!("COPY must install one executable");
    };
    assert!(matches!(source.as_str(), "socket-proxy" | "./socket-proxy"));
    assert!(matches!(
        destination.as_str(),
        ENTRYPOINT | "/opt/ponsonby/"
    ));
}
