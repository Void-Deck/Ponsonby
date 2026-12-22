// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    fs::{self, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use tokio::net::UnixStream;

const MAX_BYTES: u64 = 65_536;

pub(super) fn current_uid() -> Option<u32> {
    // macOS requires both ends of this anonymous pair to stay connected.
    let (identity, _peer) = UnixStream::pair().ok()?;
    Some(identity.peer_cred().ok()?.uid())
}

#[derive(Clone, Copy)]
enum Policy {
    Profile(u32),
    Trust(u32),
}

fn protected(entry: &Metadata, policy: Policy) -> bool {
    if let Policy::Trust(uid) = policy {
        return uid != 0
            && entry.is_file()
            && entry.len() <= 1024 * 1024
            && (entry.uid() == 0 || entry.uid() == uid)
            && entry.mode() & 0o022 == 0;
    }
    let Policy::Profile(uid) = policy else {
        return false;
    };

    uid != 0
        && entry.is_file()
        && entry.nlink() == 1
        && entry.len() <= MAX_BYTES
        && match entry.mode() & 0o7777 {
            0o400 => entry.uid() == uid,
            0o440 => entry.uid() == 0 && entry.gid() == uid,
            _ => false,
        }
}

fn same_file(observed: &Metadata, initial: &Metadata, policy: Policy) -> bool {
    protected(observed, policy)
        && observed.dev() == initial.dev()
        && observed.ino() == initial.ino()
        && observed.len() == initial.len()
        && observed.mtime() == initial.mtime()
        && observed.mtime_nsec() == initial.mtime_nsec()
        && observed.ctime() == initial.ctime()
        && observed.ctime_nsec() == initial.ctime_nsec()
}

fn load(path: &Path, policy: Policy) -> Option<Vec<u8>> {
    if path.canonicalize().ok()?.as_os_str() != path.as_os_str() {
        return None;
    }
    let initial = fs::symlink_metadata(path).ok()?;
    if !protected(&initial, policy) {
        return None;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !same_file(&file.metadata().ok()?, &initial, policy) {
        return None;
    }
    let mut input = Vec::with_capacity(initial.len() as usize);
    (&mut file)
        .take(initial.len() + 1)
        .read_to_end(&mut input)
        .ok()?;
    if input.len() as u64 != initial.len()
        || !same_file(&file.metadata().ok()?, &initial, policy)
        || !same_file(&fs::symlink_metadata(path).ok()?, &initial, policy)
    {
        return None;
    }
    Some(input)
}

pub(super) fn trust(path: &Path, uid: u32) -> Option<Vec<u8>> {
    load(path, Policy::Trust(uid))
}

pub(super) fn read(path: &Path, uid: u32) -> Option<Vec<u8>> {
    let input = load(path, Policy::Profile(uid))?;
    // Each command validates its own complete schema after this common check.
    if input.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct Reader {
        uid: u32,
    }
    (serde_json::from_slice::<Reader>(&input).ok()?.uid == uid).then_some(input)
}
