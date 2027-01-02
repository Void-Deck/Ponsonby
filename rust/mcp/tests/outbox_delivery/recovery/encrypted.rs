// SPDX-License-Identifier: AGPL-3.0-only

use super::{ApprovalState, ApprovalStorage, Snapshot, TemporaryDirectory, assert_state};
use crate::recovery_fixture::{RecoveryDirectories, assert_unavailable, private_directory};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::process::{Command, Stdio};

#[test]
#[ignore = "opt-in recovery rehearsal using local age, age-keygen and tar"]
fn encrypted_stopped_snapshot_reopens_only_with_the_current_external_anchor() {
    let directory = TemporaryDirectory::new();
    let paths = RecoveryDirectories::new(&directory.0);
    paths.initialize();

    let mut storage = paths.open();
    let draft = Snapshot::new("encrypted-pending", "Fictional backup test");
    let pending = draft
        .request(storage.ledger())
        .expect("request an approval before backup");
    assert_state(storage.ledger(), &pending, ApprovalState::Pending);
    storage
        .shutdown()
        .expect("stop the service before taking the snapshot");

    let backup = private_directory(&paths.root, "encrypted-backup");
    let identity = backup.join("rehearsal-identity");
    let status = Command::new("age-keygen")
        .arg("-o")
        .arg(&identity)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("start local age-keygen");
    assert!(
        status.success(),
        "generate the disposable recovery identity"
    );
    assert_eq!(fs::metadata(&identity).unwrap().mode() & 0o777, 0o600);

    let recipient = backup.join("recipient");
    let recipient_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&recipient)
        .expect("create a private recipient file");
    let status = Command::new("age-keygen")
        .arg("-y")
        .arg(&identity)
        .stdin(Stdio::null())
        .stdout(Stdio::from(recipient_file))
        .stderr(Stdio::null())
        .status()
        .expect("start local age-keygen public recipient extraction");
    assert!(status.success(), "derive the disposable public recipient");

    let ciphertext = backup.join("state.tar.age");
    let mut archive = Command::new("tar");
    archive.arg("-C").arg(&paths.state).args(["-cf", "-", "."]);
    let mut encrypt = Command::new("age");
    encrypt.arg("-R").arg(&recipient).arg("-o").arg(&ciphertext);
    run_pipeline(
        archive,
        encrypt,
        "encrypt the stopped state without the anchor",
    );

    let replacement = private_directory(&paths.root, "replacement-host");
    let recovered = private_directory(&replacement, "state");
    let mut decrypt = Command::new("age");
    decrypt.arg("-d").arg("-i").arg(&identity).arg(&ciphertext);
    let mut extract = Command::new("tar");
    extract.arg("-C").arg(&recovered).args(["-xf", "-"]);
    run_pipeline(
        decrypt,
        extract,
        "decrypt the private snapshot on the replacement host",
    );

    let no_anchor = replacement.join("lost-anchor");
    assert_unavailable(
        ApprovalStorage::open(&recovered, &no_anchor, paths.owner),
        "restoring the encrypted backup without the original anchor",
    );
    let mut storage = ApprovalStorage::open(&recovered, &paths.anchor, paths.owner)
        .expect("open the decrypted stopped state with the independent current anchor");
    assert_state(storage.ledger(), &pending, ApprovalState::Invalidated);
    draft
        .request(storage.ledger())
        .expect("a new review is available after recovery");
    storage
        .shutdown()
        .expect("checkpoint the recovered service");
}

fn run_pipeline(mut source: Command, mut target: Command, description: &str) {
    let mut source = source
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the recovery pipeline source");
    target
        .stdin(Stdio::from(
            source.stdout.take().expect("pipe the recovery stream"),
        ))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let target_status = target.status();
    drop(target);
    let source_status = source
        .wait()
        .expect("wait for the recovery pipeline source");
    assert!(source_status.success(), "{description}: source failed");
    assert!(
        target_status
            .expect("run the recovery pipeline target")
            .success(),
        "{description}: target failed"
    );
}
