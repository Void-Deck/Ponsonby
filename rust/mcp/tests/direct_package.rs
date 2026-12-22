// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const STAGE: &str = "/opt/ponsonby/ponsonby-stage";
const PROXY: &str = "/opt/ponsonby/socket-proxy";
const PROBE: &str = "/opt/ponsonby/probe-http";
const STATE: &str = "/var/lib/ponsonby";
const MCP_SOCKET: &str = "/run/ponsonby-ingress/mcp.sock";
const SIGN_IN_SOCKET: &str = "/run/ponsonby-sign-in/oauth.sock";
const MAIL_LINK: &str = "/run/ponsonby-mail-link";
const OWNER: &[&str] = &["owner"];

const REQUIRED: [(&str, &str); 7] = [
    ("PONSONBY_IMAGE_DIGEST", DIGEST),
    ("PONSONBY_SIGN_IN_HOST", "sign-in.example.invalid"),
    ("PONSONBY_TRAEFIK_NETWORK", "fixture-edge"),
    ("PONSONBY_MCP_NETWORK", "fixture-clients"),
    ("PONSONBY_MAILCOW_NETWORK", "fixture-provider"),
    (
        "PONSONBY_MAILCOW_IMAPS_HOST",
        "fixture-imap.example.invalid",
    ),
    (
        "PONSONBY_MAILCOW_HTTPS_HOST",
        "fixture-https.example.invalid",
    ),
];

const STORES: &[&str] = &["config", "key", "reader", "grants", "anchor", "sessions"];
const CALENDAR_STORES: &[&str] = &["task-state", "task-anchor"];
const SOCKETS: [(&str, &str); 3] = [
    ("mcp-socket", "/run/ponsonby-ingress"),
    ("sign-in-socket", "/run/ponsonby-sign-in"),
    ("mail-link-sockets", MAIL_LINK),
];

static SCRATCH_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let sequence = SCRATCH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ponsonby-compose-{}-{sequence}",
            std::process::id()
        ));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private Compose test directory");
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove private Compose test directory");
    }
}

struct Compose {
    executable: PathBuf,
    scratch: Scratch,
    packaging: PathBuf,
}

struct ComposeOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: String,
}

impl Compose {
    fn new() -> Self {
        let executable = PathBuf::from(
            std::env::var_os("PONSONBY_COMPOSE")
                .expect("set PONSONBY_COMPOSE to the standalone Compose 5.8.1 executable"),
        );
        assert!(
            executable.is_absolute(),
            "PONSONBY_COMPOSE must be absolute"
        );
        let compose = Self {
            executable,
            scratch: Scratch::new(),
            packaging: Path::new(env!("CARGO_MANIFEST_DIR")).join("../packaging"),
        };
        let version = compose.run(
            Command::new(&compose.executable).args(["version", "--short"]),
            [],
        );
        assert!(
            version.status.success(),
            "Compose version failed: {}",
            version.stderr
        );
        let version = std::str::from_utf8(&version.stdout)
            .expect("Compose version is UTF-8")
            .trim();
        assert_eq!(version.trim_start_matches('v'), "5.8.1");
        compose
    }

    fn run(
        &self,
        command: &mut Command,
        env: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> ComposeOutput {
        let stdout = self.scratch.join("stdout");
        let stderr = self.scratch.join("stderr");
        let mut child = command
            .env_clear()
            .envs(env)
            .env("HOME", &self.scratch.0)
            .env(
                "DOCKER_HOST",
                format!(
                    "unix://{}",
                    self.scratch.join("unused-docker.sock").display()
                ),
            )
            .current_dir(&self.scratch.0)
            .stdin(Stdio::null())
            .stdout(File::create(&stdout).expect("open Compose stdout"))
            .stderr(File::create(&stderr).expect("open Compose stderr"))
            .spawn()
            .expect("spawn standalone Compose");
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                outcome => {
                    let _ = child.kill();
                    child.wait().expect("reap the Compose process");
                    panic!("Compose did not finish within its process bound: {outcome:?}");
                }
            }
        };
        ComposeOutput {
            status,
            stdout: fs::read(stdout).expect("read Compose stdout"),
            stderr: String::from_utf8_lossy(&fs::read(stderr).expect("read Compose stderr"))
                .into_owned(),
        }
    }

    fn config(
        &self,
        project: &str,
        profiles: &[&str],
        extra_files: &[&Path],
        env: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> ComposeOutput {
        let mut command = Command::new(&self.executable);
        command.args(["--env-file", "/dev/null", "--project-name", project]);
        for profile in profiles {
            command.args(["--profile", profile]);
        }
        command
            .arg("-f")
            .arg(self.packaging.join("compose.direct.yaml"));
        for file in extra_files {
            command.arg("-f").arg(file);
        }
        command.args(["config", "--format", "json"]);
        self.run(&mut command, env)
    }
}

fn config_json(output: ComposeOutput) -> Value {
    assert!(output.status.success(), "config failed: {}", output.stderr);
    serde_json::from_slice(&output.stdout).expect("rendered Compose JSON")
}

fn keys(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .expect("expected Compose object")
        .keys()
        .map(String::as_str)
        .collect()
}

fn assert_absent_or_empty(value: &Value, field: &str) {
    let value = &value[field];
    assert!(
        value.is_null()
            || value.as_array().is_some_and(Vec::is_empty)
            || value.as_object().is_some_and(serde_json::Map::is_empty),
        "{field} unexpectedly present: {value}"
    );
}

fn check_mounts(layout: &Value, service: &str, project: &str, mounts: &[(&str, &str, bool)]) {
    let rendered = layout["services"][service]["volumes"]
        .as_array()
        .expect("service mounts");
    assert_eq!(rendered.len(), mounts.len(), "{service} mount count");
    for &(source, target, read_only) in mounts {
        let mount = rendered
            .iter()
            .find(|mount| mount["target"] == target)
            .unwrap_or_else(|| panic!("{service} missing mount at {target}"));
        assert_eq!(mount["type"], "volume", "{service} {target}");
        assert_eq!(
            mount["read_only"].as_bool().unwrap_or(false),
            read_only,
            "{service} {target}"
        );
        assert_eq!(mount["volume"]["nocopy"], true, "{service} {target}");
        let volume = mount["source"].as_str().expect("mount source");
        assert_eq!(
            layout["volumes"][volume]["external"], true,
            "{service} {target}"
        );
        assert_eq!(
            layout["volumes"][volume]["name"],
            format!("{project}_{source}"),
            "{service} {target}"
        );
    }
}

fn health_command(service: &Value) -> String {
    let health = &service["healthcheck"];
    assert_ne!(health["disable"], true, "health check disabled");
    health["test"]
        .as_array()
        .expect("health command")
        .iter()
        .map(|part| part.as_str().expect("health command argument"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn check_image_and_isolation(services: &Value) {
    for (name, service) in services.as_object().expect("Compose services") {
        assert_eq!(
            service["image"],
            format!("ghcr.io/void-deck/ponsonby@{DIGEST}"),
            "{name}"
        );
        assert_absent_or_empty(service, "ports");
        assert!(
            service["build"].is_null(),
            "{name} requires the published image"
        );
        assert_ne!(service["privileged"], true, "{name} must be unprivileged");
        assert_eq!(service["platform"], "linux/amd64", "{name} platform");
        assert_eq!(service["pull_policy"], "never", "{name} pull policy");
        assert_eq!(service["read_only"], true, "{name} root filesystem");
        assert_eq!(service["cap_drop"], json!(["ALL"]), "{name} capabilities");
        assert_absent_or_empty(service, "cap_add");
        let security = service["security_opt"]
            .as_array()
            .expect("security options");
        assert!(
            security.contains(&json!("no-new-privileges:true")),
            "{name} must forbid new privileges"
        );
        if name != "sign-in" {
            assert!(
                service["labels"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .all(|(label, value)| {
                        let label = label.to_ascii_lowercase();
                        !label.starts_with("traefik.")
                            || (label == "traefik.enable" && value == "false")
                    }),
                "only sign-in may advertise Traefik routes, found labels on {name}"
            );
        }
    }
    for (name, user) in [
        ("ponsonby", "62070:62070"),
        ("owner", "62070:62070"),
        ("mcp", "62074:62071"),
        ("sign-in", "62072:62072"),
        ("mail-link", "62073:62073"),
    ] {
        assert_eq!(services[name]["user"], user, "{name} UID and GID");
    }
    for local in ["ponsonby", "owner"] {
        assert_eq!(
            services[local]["network_mode"], "none",
            "{local} requires network isolation"
        );
        assert_absent_or_empty(&services[local], "networks");
    }
}

fn check_role_commands(services: &Value) {
    let reader = &services["ponsonby"];
    assert!(reader["entrypoint"].is_null() || reader["entrypoint"] == json!([STAGE]));
    assert_eq!(
        reader["command"],
        json!([
            "serve-installed",
            STATE,
            "/etc/ssl/certs/ca-certificates.crt",
            MCP_SOCKET,
            SIGN_IN_SOCKET,
            MAIL_LINK,
        ])
    );
    let health = health_command(reader);
    for argument in [PROBE, MCP_SOCKET, SIGN_IN_SOCKET] {
        assert!(
            health.contains(argument),
            "reader readiness misses {argument}"
        );
    }

    let owner = &services["owner"];
    assert_eq!(owner["profiles"], json!(OWNER));
    assert_eq!(
        owner["logging"]["driver"], "none",
        "owner output is private"
    );
    assert_eq!(
        owner["entrypoint"],
        json!([STAGE, "owner-installed", STATE])
    );
    assert_eq!(owner["command"], json!(["doctor-local"]));

    let link = &services["mail-link"];
    assert!(link["entrypoint"].is_null() || link["entrypoint"] == json!([STAGE]));
    assert_eq!(link["command"], json!(["mail-link", MAIL_LINK]));

    for (name, socket) in [("mcp", MCP_SOCKET), ("sign-in", SIGN_IN_SOCKET)] {
        let proxy = &services[name];
        let args: Vec<_> = ["entrypoint", "command"]
            .into_iter()
            .flat_map(|field| {
                proxy[field]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|arg| arg.as_str().expect("proxy argument"))
            })
            .collect();
        assert_eq!(args, [PROXY, socket], "{name} proxies its own socket");
        let health = health_command(proxy);
        for argument in [PROBE, name, "--proxy"] {
            assert!(
                health.contains(argument),
                "{name} health check misses {argument}"
            );
        }
    }
}

fn check_networks(layout: &Value, project: &str) {
    let network_roles = [
        ("mcp", "fixture-clients"),
        ("sign-in", "fixture-edge"),
        ("mail-link", "fixture-provider"),
    ];
    let networks = layout["networks"].as_object().expect("Compose networks");
    assert_eq!(
        networks.len(),
        network_roles.len(),
        "exactly the three external networks"
    );
    for (service, engine_name) in network_roles {
        let attachments = keys(&layout["services"][service]["networks"]);
        assert_eq!(attachments.len(), 1, "{service} only joins its own network");
        let key = attachments.into_iter().next().expect("attached network");
        assert_eq!(networks[key]["name"], engine_name, "{service} network");
        assert_eq!(networks[key]["external"], true, "{service} network");
        if service == "mcp" {
            assert_eq!(key, "mcp-clients", "address override network key");
            let aliases = layout["services"][service]["networks"][key]["aliases"]
                .as_array()
                .expect("project-specific MCP aliases");
            assert!(aliases.contains(&json!(format!("{project}-mcp"))));
        }
    }
}

fn normalized_rule(rule: &str) -> String {
    // Whitespace between matcher tokens does not change the rule. Quoted values do.
    rule.split('`')
        .enumerate()
        .map(|(index, part)| {
            if index.is_multiple_of(2) {
                part.split_whitespace().collect()
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("`")
}

fn check_routing(layout: &Value, project: &str, entrypoint: &str, resolver: Option<&str>) {
    let rendered_labels = layout["services"]["sign-in"]["labels"]
        .as_object()
        .expect("Traefik sign-in labels");
    let mut labels = BTreeMap::new();
    for (label, value) in rendered_labels {
        let name = label.to_ascii_lowercase();
        if !name.starts_with("traefik.") {
            continue;
        }
        if let Some(previous) = labels.insert(name, value.clone()) {
            assert_eq!(
                &previous, value,
                "conflicting values for Traefik label {label}"
            );
        }
    }
    assert_eq!(labels["traefik.enable"], "true");
    let name = format!("{project}-sign-in");
    let router = format!("traefik.http.routers.{name}");
    let rule = labels[&format!("{router}.rule")]
        .as_str()
        .expect("sign-in route rule");
    assert_eq!(
        normalized_rule(rule),
        normalized_rule(concat!(
            "Host(`sign-in.example.invalid`) && (",
            "Path(`/.well-known/oauth-authorization-server`) || ",
            "(Method(`GET`) && Path(`/.well-known/oauth-protected-resource`)) || ",
            "Path(`/authorize`) || Path(`/callback`) || Path(`/token`) || Path(`/revoke`))",
        )),
        "sign-in must expose exactly the authorized host and paths, with GET-only resource metadata"
    );
    assert!(
        labels
            .keys()
            .filter(|key| key.starts_with("traefik.http.routers."))
            .all(|key| key
                .strip_prefix(&router)
                .is_some_and(|suffix| suffix.starts_with('.'))),
        "sign-in must advertise only its project-specific router"
    );
    assert_eq!(labels[&format!("{router}.service")], name);
    assert_eq!(labels[&format!("{router}.entrypoints")], entrypoint);
    assert_eq!(labels[&format!("{router}.tls")], "true");
    assert_eq!(
        labels[&format!("{router}.observability.accesslogs")],
        "false"
    );
    assert_eq!(labels[&format!("{router}.observability.tracing")], "false");
    assert_eq!(
        labels[&format!("traefik.http.services.{name}.loadbalancer.server.port")],
        "8080"
    );
    let actual_resolver = labels
        .get(&format!("{router}.tls.certresolver"))
        .map(|value| value.as_str().expect("certificate resolver label"))
        .filter(|value| !value.is_empty());
    assert_eq!(actual_resolver, resolver);
}

fn check_mail_link(layout: &Value, imaps: &str, https: &str) {
    let env = &layout["services"]["mail-link"]["environment"];
    for (key, value) in REQUIRED
        .into_iter()
        .filter(|(key, _)| key.ends_with("_HOST") && key.contains("_MAILCOW_"))
    {
        assert_eq!(env[key], value, "{key}");
    }
    assert_eq!(env["PONSONBY_MAILCOW_IMAPS_PORT"], imaps);
    assert_eq!(env["PONSONBY_MAILCOW_HTTPS_PORT"], https);
}

fn check_layout(layout: &Value, project: &str, calendar: bool) {
    assert_eq!(layout["name"], project);
    let services = &layout["services"];
    assert_eq!(
        keys(services),
        BTreeSet::from(["ponsonby", "mcp", "sign-in", "mail-link", "owner"])
    );
    check_image_and_isolation(services);
    check_role_commands(services);
    check_networks(layout, project);

    let mut store_names = STORES.to_vec();
    if calendar {
        store_names.extend(CALENDAR_STORES);
    }
    assert_eq!(
        keys(&layout["volumes"]).len(),
        store_names.len() + SOCKETS.len()
    );
    let state_targets: Vec<_> = store_names
        .iter()
        .map(|store| format!("{STATE}/{store}"))
        .collect();
    let owner: Vec<_> = store_names
        .iter()
        .zip(&state_targets)
        .map(|(&store, target)| (store, target.as_str(), true))
        .collect();
    check_mounts(layout, "owner", project, &owner);
    let mut reader: Vec<_> = owner
        .into_iter()
        .map(|(store, target, _)| {
            (
                store,
                target,
                store != "sessions" && !CALENDAR_STORES.contains(&store),
            )
        })
        .collect();
    for (name, path) in SOCKETS {
        reader.push((name, path, name == "mail-link-sockets"));
    }
    check_mounts(layout, "ponsonby", project, &reader);
    for (service, (name, path)) in ["mcp", "sign-in", "mail-link"].into_iter().zip(SOCKETS) {
        check_mounts(
            layout,
            service,
            project,
            &[(name, path, service != "mail-link")],
        );
    }
}

#[test]
#[ignore = "requires the official standalone Docker Compose 5.8.1 executable in PONSONBY_COMPOSE"]
fn direct_package_preserves_installed_state_and_route_boundaries() {
    let compose = Compose::new();
    let project = "ponsonby-direct-fixture";
    let base = config_json(compose.config(project, OWNER, &[], REQUIRED));
    check_layout(&base, project, false);
    check_routing(&base, project, "websecure", None);
    check_mail_link(&base, "993", "443");

    let normal = config_json(compose.config(project, &[], &[], REQUIRED));
    assert_eq!(
        keys(&normal["services"]),
        BTreeSet::from(["ponsonby", "mcp", "sign-in", "mail-link"])
    );

    let reservation = compose.scratch.join("compose.override.yaml");
    fs::write(
        &reservation,
        "services:\n  mcp:\n    networks:\n      mcp-clients:\n        ipv4_address: 192.0.2.42\n",
    )
    .expect("write the documented address-only override");
    let calendar = compose.packaging.join("compose.direct-calendar.yaml");
    let with_calendar = config_json(compose.config(
        project,
        OWNER,
        &[&calendar, &reservation],
        REQUIRED.into_iter().chain([
            ("PONSONBY_TRAEFIK_ENTRYPOINT", "fixture-https"),
            ("PONSONBY_TRAEFIK_CERT_RESOLVER", "fixture-acme"),
            ("PONSONBY_MAILCOW_IMAPS_PORT", "1993"),
            ("PONSONBY_MAILCOW_HTTPS_PORT", "1443"),
        ]),
    ));
    check_layout(&with_calendar, project, true);
    assert_eq!(
        with_calendar["services"]["mcp"]["networks"]["mcp-clients"]["ipv4_address"],
        "192.0.2.42"
    );
    check_routing(
        &with_calendar,
        project,
        "fixture-https",
        Some("fixture-acme"),
    );
    check_mail_link(&with_calendar, "1993", "1443");

    for (missing, _) in REQUIRED {
        let refused = compose.config(
            project,
            OWNER,
            &[],
            REQUIRED.into_iter().filter(|(key, _)| *key != missing),
        );
        assert!(
            !refused.status.success(),
            "Compose accepted omitted {missing}"
        );
        assert!(
            refused.stderr.contains(missing),
            "Compose failed for a different reason with {missing} omitted: {}",
            refused.stderr
        );
    }
}
