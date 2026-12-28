// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

var errUpgradeCanceled = errors.New("Upgrade canceled before any changes.")

type upgradePreview struct {
	Status       string   `json:"status"`
	Project      string   `json:"project"`
	Directory    string   `json:"directory"`
	CurrentImage string   `json:"currentImage"`
	Image        string   `json:"image"`
	Services     []string `json:"services"`
	BackupParent string   `json:"backupParent"`
	Approval     string   `json:"approval"`
}

func defaultInstallDirectory() string {
	home, err := os.UserHomeDir()
	if err != nil || !validUpgradeDirectory(home) {
		return ""
	}
	return filepath.Join(home, "ponsonby")
}

func hasComposeFile(directory string) bool {
	if directory == "" {
		return false
	}
	_, err := os.Lstat(filepath.Join(directory, "compose.yaml"))
	return err == nil
}

func validUpgradeDirectory(directory string) bool {
	return filepath.IsAbs(directory) && utf8.ValidString(directory) && safeTerminalText(directory) == directory
}

func validUpgradeApproval(approval string) bool {
	if len(approval) != 64 || strings.ToLower(approval) != approval {
		return false
	}
	_, err := hex.DecodeString(approval)
	return err == nil
}

func runUpgrade(args []string, machine bool) error {
	command := ""
	if machine {
		command, args = args[0], args[1:]
	} else if !privateTerminal() {
		return errors.New("Use a private terminal for a guided upgrade, or run ponsonby-setup upgrade plan --directory ABS.")
	}

	var directory, approval, backupFile, recoveryIdentity string
	var plain bool
	for len(args) > 0 {
		option := args[0]
		args = args[1:]
		switch option {
		case "--plain":
			if machine || plain {
				return errors.New("Use --plain once for a guided upgrade. See --help.")
			}
			plain = true
		case "--directory":
			if command == "verify-backup" || directory != "" || len(args) == 0 || !validUpgradeDirectory(args[0]) {
				return errors.New("Use --directory once with an absolute path. See --help.")
			}
			directory, args = args[0], args[1:]
		case "--approve":
			if command != "apply" || approval != "" || len(args) == 0 || !validUpgradeApproval(args[0]) {
				return errors.New("Use --approve once with the reviewed plan's hash when applying an upgrade. See --help.")
			}
			approval, args = args[0], args[1:]
		case "--backup-file", "--recovery-identity":
			value := &backupFile
			if option == "--recovery-identity" {
				value = &recoveryIdentity
			}
			if !machine || *value != "" || len(args) == 0 || !validUpgradeDirectory(args[0]) {
				return errors.New("Use each encrypted backup option once with an absolute path. See --help.")
			}
			*value, args = args[0], args[1:]
		default:
			return errors.New("Check the upgrade options with --help.")
		}
	}
	if machine {
		if (backupFile == "") != (recoveryIdentity == "") || (command == "verify-backup" && backupFile == "") {
			return errors.New("Supply both --backup-file and --recovery-identity for an encrypted backup.")
		}
		hostArgs := []string{"upgrade-" + command}
		if backupFile != "" {
			hostArgs = append(hostArgs, "--backup-file", backupFile, "--recovery-identity", recoveryIdentity)
		}
		if command == "verify-backup" {
			return runHost(hostArgs, nil, nil)
		}
		if directory == "" || (command == "apply" && approval == "") {
			return errors.New("Supply --directory with an absolute path, and supply --approve when applying an upgrade.")
		}
		hostArgs = append(hostArgs, "--directory", directory)
		if command == "apply" {
			hostArgs = append(hostArgs, "--approve", approval)
		}
		return runHost(hostArgs, nil, nil)
	}
	if directory == "" {
		directory = defaultInstallDirectory()
		if directory == "" {
			return errors.New("Use --directory to give the absolute path to your Ponsonby installation.")
		}
	}
	return guidedUpgrade(directory, newSetupPrompt(plain || os.Getenv("TERM") == "dumb"))
}

func guidedUpgrade(directory string, prompt setupPrompt) error {
	prompt.line("Checking the installation and the upgrade image…")
	var preview upgradePreview
	if err := runHost([]string{"upgrade-plan", "--directory", directory}, nil, &preview); err != nil {
		return errors.New(safeTerminalText(err.Error()))
	}
	switch preview.Status {
	case "current":
		prompt.line("This installation already uses the image in this installer.")
		return nil
	case "ready":
		if preview.Project == "" || !validUpgradeDirectory(preview.Directory) ||
			preview.CurrentImage == "" || preview.Image == "" || len(preview.Services) == 0 ||
			!validUpgradeDirectory(preview.BackupParent) || !validUpgradeApproval(preview.Approval) {
			return errors.New("Setup could not read the upgrade plan.")
		}
	default:
		return errors.New("Setup could not read the upgrade plan.")
	}

	prompt.heading("Review upgrade")
	prompt.row("Compose project", preview.Project)
	prompt.row("Install directory", preview.Directory)
	prompt.row("Services", strings.Join(preview.Services, ", "))
	prompt.row("Current image", preview.CurrentImage)
	prompt.row("Upgrade image", preview.Image)
	prompt.row("Backup parent", preview.BackupParent)
	prompt.line("Ponsonby will be temporarily unavailable during the upgrade.")
	prompt.line("Setup will make and verify a private backup of the stopped installation beside the install directory before changing the image.")
	prompt.line("The Compose file will retain your existing settings and change only the Ponsonby image.")
	prompt.line("If the available tools change, mailbox holders may need to review consent again and resubscribe to alerts.")
	choice, err := prompt.choose("Apply this upgrade?", "", "no", []setupChoice{{"No", "no"}, {"Upgrade now", "yes"}})
	if errors.Is(err, errSetupCanceled) {
		return errUpgradeCanceled
	}
	if err != nil {
		return err
	}
	if choice != "yes" {
		return errUpgradeCanceled
	}
	return runHost([]string{"upgrade-interactive", "--directory", directory, "--approve", preview.Approval}, nil, nil)
}
