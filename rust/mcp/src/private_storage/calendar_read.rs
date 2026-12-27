// SPDX-License-Identifier: AGPL-3.0-only

//! Record an unresolved collection check before sending any DAV request.
//! A reader that finds the marker cannot assume the calendar still exists.

use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

use super::{DatabaseFile, Unavailable, private_file};

pub(crate) struct CalendarReadMarker {
    file: File,
    path: PathBuf,
}

pub(crate) enum StartReadError {
    Refused,
    Uncertain,
}

impl DatabaseFile {
    // Only the opaque, validated local operation reference identifies this check.
    fn marker_path(&self, operation: &str) -> PathBuf {
        self.directory
            .canonical
            .join(format!("calendar-{operation}.pending"))
    }

    pub(crate) fn no_pending_read(&self, operation: &str) -> bool {
        self.directory.verify().is_ok()
            && matches!(fs::symlink_metadata(self.marker_path(operation)),
                Err(e) if e.kind() == ErrorKind::NotFound)
    }

    pub(crate) fn start_read(&self, operation: &str) -> Result<CalendarReadMarker, StartReadError> {
        self.directory
            .verify()
            .map_err(|_| StartReadError::Refused)?;
        let path = self.marker_path(operation);
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| StartReadError::Refused)?;
        // After exclusive creation, even an error can leave a durable reservation.
        // Never unlink a path whose identity or persistence we could not verify.
        let marker = CalendarReadMarker { file, path };
        marker
            .persist(self)
            .map_err(|_| StartReadError::Uncertain)?;
        Ok(marker)
    }
}

impl CalendarReadMarker {
    fn persist(&self, anchor: &DatabaseFile) -> Result<(), Unavailable> {
        self.file.sync_all()?;
        File::open(&anchor.directory.canonical)?.sync_all()?;
        self.verify(anchor)
    }

    pub(crate) fn verify(&self, anchor: &DatabaseFile) -> Result<(), Unavailable> {
        anchor.directory.verify()?;
        let uid = anchor.directory.uid;
        if private_file(&self.file.metadata()?, uid)?
            != private_file(&fs::symlink_metadata(&self.path)?, uid)?
        {
            return Err(Unavailable);
        }
        Ok(())
    }

    // Only remove this reader's reservation. Retain it on every uncertain write.
    pub(crate) fn clear(self, anchor: &DatabaseFile) -> Result<(), Unavailable> {
        self.verify(anchor)?;
        fs::remove_file(self.path)?;
        File::open(&anchor.directory.canonical)?.sync_all()?;
        Ok(())
    }
}
