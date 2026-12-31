# SPDX-License-Identifier: AGPL-3.0-only
"""One operator-approved, encrypted copy of the stopped installation."""

from dataclasses import dataclass
from pathlib import Path

from encrypted_backup import (
    EncryptedBackup, check_age_round_trip, recheck_backup_inputs, review_encrypted_backup,
    save_encrypted_backup, stage_encrypted_backup,
)
from first_install.stack import SetupError


@dataclass(frozen=True)
class BackupRequest:
    target: EncryptedBackup
    identity_path: str

    @classmethod
    def prepare(cls, args, directory, fd):
        if Path(args["--recovery-identity"]).is_relative_to(directory):
            raise SetupError()
        target = review_encrypted_backup(args, directory, fd)
        check_age_round_trip(target.key)
        return cls(target, args["--recovery-identity"])

    def commitment(self):
        # The public recipient binds the key without retaining secret bytes.
        return [self.target.review(), self.target.parent_identity, self.identity_path]

    def stage(self):
        return stage_encrypted_backup(self.target)

    def recheck(self):
        recheck_backup_inputs(self.target, self.identity_path)

    def save(self, project, archive):
        project.owner_checks()
        self.recheck()
        return save_encrypted_backup(project, archive)
