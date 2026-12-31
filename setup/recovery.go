// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"charm.land/huh/v2"
	"golang.org/x/term"
)

var errRecoveryCanceled = errors.New("Recovery canceled before changes.")

func runRecoveryMenu(args []string) error {
	if len(args) > 1 || (len(args) == 1 && args[0] != "--plain") {
		return errors.New("Use ponsonby-setup recovery [--plain]. See --help for recovery commands.")
	}
	if !privateTerminal() {
		return errors.New("Open recovery in a private terminal. For JSON, use upgrade verify-backup, restore plan or recover plan.")
	}
	return guidedRecovery("", newSetupPrompt(len(args) == 1 || os.Getenv("TERM") == "dumb"))
}

func guidedRecovery(directory string, prompt setupPrompt) error {
	stopHost := hostSignals()
	defer signal.Stop(stopHost)
	ctx, stopPrompt := signal.NotifyContext(prompt.ctx, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stopPrompt()
	prompt.ctx = ctx
	prompt = prompt.stage("Backup verification and recovery")
	action, err := prompt.choose("Choose a recovery action", "", "cancel", []setupChoice{
		{"Verify an encrypted backup", "verify"},
		{"Restore on the original host", "restore"},
		{"Recover on a replacement host", "recover"},
		{"Cancel", "cancel"},
	})
	if errors.Is(err, errSetupCanceled) || ctx.Err() != nil {
		return errRecoveryCanceled
	}
	if err != nil {
		return err
	}
	if action == "cancel" {
		return errRecoveryCanceled
	}
	if action != "verify" && (runtime.GOOS != "linux" || os.Geteuid() != 0) {
		return errors.New("For offline restore or replacement recovery, run the verified installer with local root access using sudo from the installation account.")
	}
	var backup encryptedBackupPaths
	fields := []setupInput{
		{label: encryptedBackupFileLabel, description: "Enter the absolute path to an existing private archive.", value: &backup.archive},
		{label: recoveryIdentityLabel, description: recoveryIdentityHelp, value: &backup.recoveryIdentity},
	}
	var expectedDigest string
	switch action {
	case "restore":
		prompt.line("Isolate public access and delivery, stop the original project without removing its volumes, and save a separate copy of the stopped state.")
		if directory == "" {
			fields = append(fields, setupInput{label: "Original installation directory", description: "Enter the absolute path to the stopped installation.", value: &directory})
		}
	case "recover":
		prompt.line("Use a new, empty Docker host with public access and delivery isolated. Prepare its original networks and preload the verified archived image.")
		directory = ""
		fields = append(fields,
			setupInput{label: "Replacement installation directory", description: "Enter the absolute path to an existing empty private directory with mode 0700.", value: &directory},
			setupInput{label: "Expected backup SHA-256", description: "Use the 64 lowercase hexadecimal characters from your independent trusted record.", value: &expectedDigest},
		)
	}
	if err := prompt.readRecoveryFields(fields); err != nil {
		return err
	}
	if !validUpgradePath(backup.archive) || !validUpgradePath(backup.recoveryIdentity) ||
		filepath.Clean(backup.archive) == filepath.Clean(backup.recoveryIdentity) {
		return errors.New("Supply separate absolute paths to the existing encrypted backup and recovery identity files.")
	}
	if action == "verify" {
		return verifyRecoveryBackup(backup, prompt, stopHost)
	}
	if !validUpgradePath(directory) || directory == "/" {
		return errors.New("Supply the absolute path to the installation directory.")
	}
	options := append(backup.hostOptions(), "--directory", directory)
	if action == "recover" {
		if !validUpgradeApproval(expectedDigest) {
			return errors.New("Supply the independently recorded backup checksum as 64 lowercase hexadecimal characters.")
		}
		options = append(options, "--backup-sha256", expectedDigest)
	}
	return reviewAndApplyRecovery(action, directory, expectedDigest, options, prompt, stopHost)
}

func (p setupPrompt) readRecoveryFields(fields []setupInput) error {
	if !p.plain {
		groups := make([]*huh.Group, 0, len(fields))
		for _, field := range fields {
			groups = append(groups, huh.NewGroup(huh.NewInput().Title(field.label).
				Description(field.description).EchoMode(huh.EchoModeNone).Value(field.value)))
		}
		err := p.run(huh.NewForm(groups...))
		if errors.Is(err, errSetupCanceled) {
			return errRecoveryCanceled
		}
		return err
	}
	p.line("Your entries are hidden. Press Ctrl+C to cancel.")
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
	for _, field := range fields {
		fmt.Fprint(os.Stdout, strings.ReplaceAll(p.setting(field.label, field.description), "\n", "\r\n")+"\r\n")
		answer := make(chan string, 1)
		go func() {
			defer close(answer)
			if value, err := terminal.ReadPassword(field.label + " > "); err == nil {
				answer <- value
			}
		}()
		select {
		case <-p.ctx.Done():
			return errRecoveryCanceled
		case value, ok := <-answer:
			if !ok || p.ctx.Err() != nil {
				return errRecoveryCanceled
			}
			*field.value = value
		}
	}
	return nil
}

func verifyRecoveryBackup(paths encryptedBackupPaths, prompt setupPrompt, stop <-chan os.Signal) error {
	prompt.line("Verifying the encrypted archive and recovery identity…")
	var receipt struct{ Status, Backup string }
	err := runHostWithSignals(append([]string{"upgrade-verify-backup"}, paths.hostOptions()...), nil, &receipt, stop)
	if prompt.ctx.Err() != nil {
		return errRecoveryCanceled
	}
	if err != nil || receipt.Status != "verified" || receipt.Backup != filepath.Clean(paths.archive) {
		return errors.New("Could not verify the encrypted backup. Check the private archive, separate age identity, Python, age and age-keygen.")
	}
	prompt.line("Encrypted backup verified. Use a trusted copy or independently recorded checksum before recovery.")
	return nil
}

type recoveryReceipt struct {
	Status, Directory, Project, CurrentImage, Image, BackupDigest, Approval string
	Changes                                                                 map[string]int
	Warnings                                                                []string
}

var recoveryProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (plan recoveryReceipt) matches(action, directory, expectedDigest string) bool {
	if plan.Status != "ready" || plan.Directory != filepath.Clean(directory) ||
		!recoveryProject.MatchString(plan.Project) || !imagePin.MatchString(plan.Image) ||
		!validUpgradeApproval(plan.BackupDigest) || !validUpgradeApproval(plan.Approval) ||
		len(plan.Warnings) == 0 || slices.Contains(plan.Warnings, "") {
		return false
	}
	if action == "recover" {
		return plan.BackupDigest == expectedDigest && plan.CurrentImage == "" && plan.Changes == nil
	}
	if !imagePin.MatchString(plan.CurrentImage) || len(plan.Changes) == 0 {
		return false
	}
	roles := []string{"anchor", "config", "grants", "key", "reader", "sessions", "task-anchor", "task-state"}
	for role, count := range plan.Changes {
		if !slices.Contains(roles, role) || count < 0 {
			return false
		}
	}
	return true
}

func reviewAndApplyRecovery(action, directory, expectedDigest string, options []string, prompt setupPrompt, stop <-chan os.Signal) error {
	prompt.line("Checking the encrypted backup and offline target…")
	var plan recoveryReceipt
	err := runHostWithSignals(append([]string{action + "-plan"}, options...), nil, &plan, stop)
	if prompt.ctx.Err() != nil {
		return errRecoveryCanceled
	}
	if err != nil {
		return recoveryFailure(action, false, err)
	}
	if !plan.matches(action, directory, expectedDigest) {
		return errors.New("Setup could not verify the recovery plan. Keep the project offline and check the existing CLI plan.")
	}
	if err := confirmRecovery(action, plan, prompt); err != nil {
		return err
	}
	prompt.line("Applying the approved plan. Keep the project offline…")
	var result recoveryReceipt
	args := append(append([]string{action + "-apply"}, options...), "--approve", plan.Approval)
	if err := runHostWithSignals(args, nil, &result, stop); err != nil {
		if errors.Is(err, errRecoveryCanceled) {
			return err
		}
		return recoveryFailure(action, true, err)
	}
	identityMatches := result.Project == plan.Project && result.Image == plan.Image && result.BackupDigest == plan.BackupDigest
	if identityMatches && action == "restore" && result.Status == "restored" {
		prompt.line("The installation was restored and remains offline.")
	} else if identityMatches && action == "recover" && result.Status == "recovered" && result.Directory == plan.Directory {
		prompt.line("The replacement was recovered and remains offline.")
	} else {
		return recoveryFailure(action, true, nil)
	}
	prompt.line("Verify enrollment and permissions, then reconcile pending deliveries before restarting.")
	return nil
}
