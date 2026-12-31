// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

var errBackupCanceled = errors.New("Backup canceled before changes.")

type backupReport struct {
	restartReport
	EncryptedBackup *encryptedBackupPreview `json:"encryptedBackup,omitempty"`
	BackupDigest    string                  `json:"backupDigest,omitempty"`
}

func runBackup(args []string) error {
	usage := errors.New("Use backup plan or backup apply with --directory, --backup-file and --recovery-identity. Apply also needs --approve. See --help.")
	if len(args) < 7 || len(args)%2 != 1 || (args[0] != "plan" && args[0] != "apply") {
		return usage
	}
	var paths encryptedBackupPaths
	var directory, approval string
	options := map[string]*string{"--directory": &directory, "--backup-file": &paths.archive, "--recovery-identity": &paths.recoveryIdentity}
	for i := 1; i < len(args); i += 2 {
		name, value := args[i], args[i+1]
		if name == "--approve" {
			if args[0] != "apply" || approval != "" || !validUpgradeApproval(value) {
				return usage
			}
			approval = value
		} else if dest, ok := options[name]; ok && *dest == "" && validUpgradePath(value) && filepath.Clean(value) == value && value != "/" {
			*dest = value
		} else {
			return usage
		}
	}
	if directory == "" || paths.archive == "" || paths.recoveryIdentity == "" || paths.archive == paths.recoveryIdentity || (args[0] == "apply" && approval == "") {
		return usage
	}
	stop := hostSignals()
	defer signal.Stop(stop)
	report, err := backupInstallation(directory, paths, approval, stop)
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		return reportedFailure
	}
	return nil
}

func backupInstallation(directory string, paths encryptedBackupPaths, approval string, stop <-chan os.Signal) (backupReport, error) {
	var empty backupReport
	var response struct {
		backupReport
		Check string
	}
	command := append([]string{"backup-plan", "--directory", directory}, paths.hostOptions()...)
	fallback := errors.New("Could not verify the backup plan. Check Docker access, the archive location and the separate recovery identity.")
	if approval != "" {
		command[0] = "backup-apply"
		command = append(command, "--approve", approval)
		fallback = errors.New("Backup completion is uncertain. Check the original services and verify any new archive. Do not repeat the operation.")
	}
	if err := runHostWithSignals(command, nil, &response, stop); err != nil {
		if errors.Is(err, pythonRequired) || errors.Is(err, errBackupCanceled) {
			return empty, err
		}
		return empty, fallback
	}
	if response.Status == "error" {
		switch response.Check {
		case "installation", "services":
			return empty, errors.New("Could not verify the installation. Check the folder and run status. No services stopped.")
		case "destination":
			return empty, errors.New("Use a new backup file in a private directory outside the installation. Check age, age-keygen and your separate private recovery identity. No services stopped.")
		case "approval":
			return empty, errors.New("This approval does not match the current backup plan. Review a fresh plan. No services stopped.")
		case "route":
			return empty, errors.New("Public HTTPS checks failed. Check the routes with doctor. No services stopped.")
		case "backup", "stop", "start":
			return empty, errors.New("Backup did not finish. Services may be stopped. Preserve the original volumes and previous backup. Check the containers and any new archive before recovery.")
		case "verification", "finalization":
			return empty, errors.New("The original containers started, but verification did not finish. Check the public routes and verify the encrypted backup separately.")
		}
		return empty, fallback
	}
	if response.Check != "" || !response.hasInstalledServices() {
		return empty, fallback
	}
	if approval == "" {
		if response.Status != "ready" || !response.Downtime || !validUpgradeApproval(response.Approval) ||
			response.Route != "" || response.BackupDigest != "" || !response.EncryptedBackup.matches(&paths) {
			return empty, fallback
		}
	} else if response.Status != "backedUp" || response.Route != "verified" ||
		response.Approval != "" || response.Downtime || response.EncryptedBackup != nil || !validUpgradeApproval(response.BackupDigest) {
		return empty, fallback
	}
	return response.backupReport, nil
}

func (p setupPrompt) createBackup(directory string) error {
	stop := hostSignals()
	defer signal.Stop(stop)
	ctx, cancel := signal.NotifyContext(p.ctx, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer cancel()
	p.ctx = ctx
	p = p.stage("Create an encrypted backup")
	var paths encryptedBackupPaths
	err := p.readRecoveryFields([]setupInput{
		{label: encryptedBackupFileLabel, description: encryptedBackupFileHelp, value: &paths.archive},
		{label: recoveryIdentityLabel, description: recoveryIdentityHelp, value: &paths.recoveryIdentity},
	})
	if errors.Is(err, errRecoveryCanceled) || ctx.Err() != nil {
		return errBackupCanceled
	}
	if err != nil {
		return err
	}
	for _, name := range []string{paths.archive, paths.recoveryIdentity} {
		if !validUpgradePath(name) || name == "/" || name != filepath.Clean(name) {
			return errors.New("Use full paths to a new backup file and a separate recovery identity.")
		}
	}
	plan, err := backupInstallation(directory, paths, "", stop)
	if ctx.Err() != nil {
		return errBackupCanceled
	}
	if err != nil {
		return err
	}
	p.heading("Review your backup")
	p.row("Services", strings.Join(plan.Services, ", "))
	p.row("Installed image", plan.CurrentImage)
	p.row("Save to", plan.EncryptedBackup.Destination)
	p.row("Public recovery key", plan.EncryptedBackup.Recipient)
	p.line("Connections will be unavailable while the original services stop, the encrypted backup is verified and those services restart.")
	p.section, p.summary = "", ""
	action, err := p.choose("Create this backup?", "", "cancel", []setupChoice{{"Cancel", "cancel"}, {"Create backup", "create"}})
	if ctx.Err() != nil || errors.Is(err, errSetupCanceled) || (err == nil && action != "create") {
		return errBackupCanceled
	}
	if err != nil {
		return err
	}
	p.line("Backing up the stopped installation. Wait for verification before leaving this terminal.")
	report, err := backupInstallation(directory, paths, plan.Approval, stop)
	if err != nil {
		return err
	}
	p.line("Encrypted backup verified. The original services and public HTTPS checks passed.")
	p.row("Backup SHA-256", report.BackupDigest)
	p.line("Keep this checksum separately from the archive. Store the recovery key in a safe place on another device.")
	return nil
}
