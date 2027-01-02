// SPDX-License-Identifier: AGPL-3.0-only

use ponsonby_mcp::outbox::approval::{ApprovalError, ApprovalStorage};
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

pub(super) struct RecoveryDirectories {
    pub(super) root: PathBuf,
    pub(super) state: PathBuf,
    pub(super) anchor: PathBuf,
    pub(super) owner: u32,
}

impl RecoveryDirectories {
    pub(super) fn new(root: &Path) -> Self {
        let root = fs::canonicalize(root).expect("locate the private fixture root");
        let owner = fs::metadata(&root).expect("read fixture ownership").uid();
        Self {
            state: private_directory(&root, "state"),
            anchor: private_directory(&root, "anchor"),
            root,
            owner,
        }
    }

    pub(super) fn initialize(&self) {
        ApprovalStorage::initialize(&self.state, &self.anchor, self.owner)
            .expect("initialize a new approval store and independent anchor");
    }

    pub(super) fn open(&self) -> ApprovalStorage {
        ApprovalStorage::open(&self.state, &self.anchor, self.owner)
            .expect("open the current approval state")
    }
}

pub(super) fn private_directory(parent: &Path, name: &str) -> PathBuf {
    let path = parent.join(name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .expect("create a private recovery fixture directory");
    path
}

pub(super) fn copy_contents(source: &Path, destination: &Path) {
    for entry in fs::read_dir(source).expect("list stopped snapshot files") {
        let entry = entry.expect("read snapshot entry");
        let kind = entry.file_type().expect("read snapshot entry type");
        let restored = destination.join(entry.file_name());
        if kind.is_dir() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&restored)
                .expect("restore a private snapshot directory");
            copy_contents(&entry.path(), &restored);
        } else {
            assert!(kind.is_file(), "snapshot contains ordinary files only");
            fs::copy(entry.path(), restored).expect("restore private snapshot file");
        }
    }
}

pub(super) fn assert_unavailable(result: Result<ApprovalStorage, ApprovalError>, scenario: &str) {
    assert!(
        matches!(result, Err(ApprovalError::Unavailable)),
        "approval storage must remain unavailable after {scenario}"
    );
}
