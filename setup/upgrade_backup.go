// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"charm.land/huh/v2"
	"golang.org/x/term"
)

type encryptedBackupPaths struct {
	archive          string
	recoveryIdentity string
}

func (paths encryptedBackupPaths) hostOptions() []string {
	return []string{"--backup-file", paths.archive, "--recovery-identity", paths.recoveryIdentity}
}

type encryptedBackupPreview struct {
	Format      string `json:"format"`
	Destination string `json:"destination"`
	Recipient   string `json:"recipient"`
}

var nativeAgeRecipient = regexp.MustCompile(`^age1[a-z0-9]{58}$`)

func (preview *encryptedBackupPreview) matches(paths *encryptedBackupPaths) bool {
	if paths == nil {
		return preview == nil
	}
	return preview != nil && preview.Format == "age-tar-v1" &&
		preview.Destination == filepath.Clean(paths.archive) && nativeAgeRecipient.MatchString(preview.Recipient)
}

const (
	encryptedBackupFileLabel = "Encrypted backup file"
	recoveryIdentityLabel    = "Recovery identity file"
	encryptedBackupFileHelp  = "Use an unused absolute path in your own folder with mode 0700 outside the installation."
	recoveryIdentityHelp     = "Enter the absolute path to your separate private age identity file. Never paste the key contents."
)

func (p setupPrompt) encryptedBackupPaths() (encryptedBackupPaths, error) {
	var paths encryptedBackupPaths
	if p.plain {
		if err := p.readPlainBackupPaths(&paths); err != nil {
			return encryptedBackupPaths{}, err
		}
	} else {
		form := huh.NewForm(
			huh.NewGroup(huh.NewInput().Title(encryptedBackupFileLabel).Description(encryptedBackupFileHelp).
				EchoMode(huh.EchoModeNone).Value(&paths.archive)),
			huh.NewGroup(huh.NewInput().Title(recoveryIdentityLabel).Description(recoveryIdentityHelp).
				EchoMode(huh.EchoModeNone).Value(&paths.recoveryIdentity)),
		)
		if err := p.run(form); err != nil {
			return encryptedBackupPaths{}, err
		}
	}
	if !validUpgradePath(paths.archive) || !validUpgradePath(paths.recoveryIdentity) {
		return encryptedBackupPaths{}, errors.New("Enter absolute paths for the encrypted backup and the recovery identity file.")
	}
	if filepath.Clean(paths.archive) == filepath.Clean(paths.recoveryIdentity) {
		return encryptedBackupPaths{}, errors.New("Choose separate paths for the encrypted backup and the recovery identity file.")
	}
	return paths, nil
}

func (p setupPrompt) readPlainBackupPaths(paths *encryptedBackupPaths) error {
	p.line(encryptedBackupFileHelp)
	p.line(recoveryIdentityHelp)
	p.line("Your entries are hidden. Press Ctrl+C to cancel the upgrade.")
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		return errors.New("Setup could not hide input on this terminal.")
	}
	defer term.Restore(fd, state)
	terminal := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{p.input, os.Stdout}, "")
	paths.archive, err = terminal.ReadPassword(encryptedBackupFileLabel + " > ")
	if err != nil {
		return errSetupCanceled
	}
	paths.recoveryIdentity, err = terminal.ReadPassword(recoveryIdentityLabel + " > ")
	if err != nil {
		return errSetupCanceled
	}
	return nil
}
