// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/hex"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

var errUpgradeCanceled = errors.New("Upgrade canceled. Ponsonby was not changed.")

type directPreview struct {
	AdoptionRequired     bool
	Files                []string
	Address, MCP, Issuer string
	Networks, Volumes    map[string]string
}

type upgradePreview struct {
	Direct                     *directPreview
	EncryptedBackup            *encryptedBackupPreview `json:"encryptedBackup"`
	ChatPasskeys               chatPasskeysReview      `json:"chatPasskeys"`
	ApprovedSending            *approvedSendingPreview `json:"approvedSending"`
	SubmissionDiscovery        submissionDiscovery     `json:"submissionDiscovery"`
	ConnectionsURL             string                  `json:"connectionsUrl"`
	RequiresEncryptedBackup    bool                    `json:"requiresEncryptedBackup"`
	Status                     string                  `json:"status"`
	Project                    string                  `json:"project"`
	Directory                  string                  `json:"directory"`
	CurrentImage               string                  `json:"currentImage"`
	Image                      string                  `json:"image"`
	Services                   []string                `json:"services"`
	BackupParent               string                  `json:"backupParent"`
	Approval                   string                  `json:"approval"`
	Warnings                   []string                `json:"warnings"`
	RequiresSignInConfirmation *bool                   `json:"requiresServerWideSignInConfirmation"`
}

type upgradeSettings struct {
	chatPasskeys    string
	approvedSending approvedSendingRequest
}

func (settings upgradeSettings) appendHostOptions(args []string) []string {
	if settings.chatPasskeys != "" {
		args = append(args, "--chat-passkeys", settings.chatPasskeys)
	}
	return settings.approvedSending.appendHostOptions(args)
}

func defaultInstallDirectory() string {
	home, err := os.UserHomeDir()
	if err != nil || !validUpgradePath(home) {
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

func validUpgradePath(path string) bool {
	return filepath.IsAbs(path) && utf8.ValidString(path) && safeTerminalText(path) == path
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
	var settings upgradeSettings
	var plain, adopt, confirmSignIn bool
	for len(args) > 0 {
		option := args[0]
		args = args[1:]
		switch option {
		case "--adopt":
			if command != "apply" || adopt {
				return errors.New("Use --adopt once, only when applying a reviewed direct upgrade.")
			}
			adopt = true
		case "--confirm-server-wide-sign-in":
			if command != "apply" || confirmSignIn {
				return errors.New("Use --confirm-server-wide-sign-in once, only when applying a reviewed upgrade.")
			}
			confirmSignIn = true
		case "--chat-passkeys":
			if command == "verify-backup" || settings.chatPasskeys != "" || len(args) == 0 ||
				(args[0] != "on" && args[0] != "off") {
				return errors.New("Use --chat-passkeys once with on or off when planning or applying an upgrade.")
			}
			settings.chatPasskeys, args = args[0], args[1:]
		case "--submission-host":
			if command == "verify-backup" || settings.approvedSending.host != "" || len(args) == 0 || (args[0] != submissionOff && !validSubmissionDestination(args[0])) {
				return errors.New("Use --submission-host once with a private DNS name, the verified Docker gateway or off.")
			}
			settings.approvedSending.host, args = args[0], args[1:]
		case "--provider-does-not-file-sent":
			if command == "verify-backup" || settings.approvedSending.providerDoesNotFileSent {
				return errors.New("Use --provider-does-not-file-sent once for an upgrade with an explicit submission host.")
			}
			settings.approvedSending.providerDoesNotFileSent = true
		case "--plain":
			if machine || plain {
				return errors.New("Use --plain once for a guided upgrade. See --help.")
			}
			plain = true
		case "--directory":
			if command == "verify-backup" || directory != "" || len(args) == 0 || !validUpgradePath(args[0]) {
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
			if !machine || *value != "" || len(args) == 0 || !validUpgradePath(args[0]) {
				return errors.New("Use each encrypted backup option once with an absolute path. See --help.")
			}
			*value, args = args[0], args[1:]
		default:
			return errors.New("Check the upgrade options with --help.")
		}
	}
	if settings.approvedSending.providerDoesNotFileSent && !settings.approvedSending.enablesSending() {
		return errors.New("Supply an explicit --submission-host destination with --provider-does-not-file-sent.")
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
		hostArgs = settings.appendHostOptions(hostArgs)
		if command == "apply" {
			hostArgs = append(hostArgs, "--approve", approval)
			if confirmSignIn {
				hostArgs = append(hostArgs, "--confirm-server-wide-sign-in", "yes")
			}
			if adopt {
				hostArgs = append(hostArgs, "--adopt", "yes")
			}
		}
		return runHost(hostArgs, nil, nil)
	}
	if directory == "" {
		directory = defaultInstallDirectory()
		if directory == "" {
			return errors.New("Use --directory to give the absolute path to your Ponsonby installation.")
		}
	}
	return guidedUpgrade(directory, newSetupPrompt(plain || os.Getenv("TERM") == "dumb"), settings)
}

func readUpgradePreview(directory string, backup *encryptedBackupPaths, settings upgradeSettings) (upgradePreview, error) {
	var preview upgradePreview
	args := settings.appendHostOptions([]string{"upgrade-plan", "--directory", directory})
	if backup != nil {
		args = append(args, backup.hostOptions()...)
	}
	if err := runHost(args, nil, &preview); err != nil {
		var problem *hostProblem
		if errors.As(err, &problem) && problem.Reason == "submissionGateway" {
			return upgradePreview{}, errSubmissionGateway
		}
		return upgradePreview{}, errors.New(safeTerminalText(err.Error()))
	}
	if host := preview.SubmissionDiscovery.SuggestedHost; host != "" && host != "postfix-mailcow" && !isPrivateIPv4Literal(host) {
		return upgradePreview{}, errors.New("Setup could not confirm the suggested Mailcow server name.")
	}
	if isPrivateIPv4Literal(settings.approvedSending.host) && preview.SubmissionDiscovery.SuggestedHost != settings.approvedSending.host {
		return upgradePreview{}, errors.New("Setup could not confirm the reviewed private Docker gateway.")
	}
	if settings.chatPasskeys != "" && (preview.ChatPasskeys.Origin == "" || preview.ChatPasskeys.Issuer == "" ||
		preview.ChatPasskeys.Enabled != (settings.chatPasskeys == "on")) {
		return upgradePreview{}, errors.New("Setup could not read the planned ChatGPT card address and passkey setting.")
	}
	if settings.approvedSending.host != "" && (!settings.approvedSending.matches(preview.ApprovedSending) ||
		!validConnectionsURL(preview.ConnectionsURL)) {
		return upgradePreview{}, errors.New("Setup could not read the planned approved sending setting and Your connections address.")
	}
	if preview.Status == "current" {
		return preview, nil
	}
	if preview.Status != "ready" || preview.Project == "" || !validUpgradePath(preview.Directory) ||
		preview.CurrentImage == "" || preview.Image == "" || len(preview.Services) == 0 ||
		!validUpgradePath(preview.BackupParent) || !validUpgradeApproval(preview.Approval) ||
		preview.RequiresSignInConfirmation == nil || len(preview.Warnings) == 0 ||
		!preview.EncryptedBackup.matches(backup) {
		return upgradePreview{}, errors.New("Setup could not read the upgrade plan.")
	}
	return preview, nil
}

const currentImageNotice = "This installation already uses the image in this installer."

func (p setupPrompt) reportCurrentUpgrade(preview upgradePreview, settings upgradeSettings) {
	p.line(currentImageNotice)
	if settings.chatPasskeys != "" {
		p.line("ChatGPT passkey tests already have the requested setting.")
		p.reviewChatPasskeys(preview.ChatPasskeys)
	}
	if settings.approvedSending.host != "" {
		p.line("Approved sending already has the requested setting.")
		p.reviewApprovedSending(*preview.ApprovedSending, preview.ConnectionsURL)
	}
}

func directResources(roles map[string]string) string {
	names := make([]string, 0, len(roles))
	for role, name := range roles {
		names = append(names, role+" → "+name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func guidedUpgrade(directory string, prompt setupPrompt, settings upgradeSettings) error {
	tools := localPackages()
	if err := tools.checkSetupTools(prompt); err != nil {
		return err
	}
	prompt.line("Checking the installation and the upgrade image…")
	preview, err := readUpgradePreview(directory, nil, settings)
	if err != nil {
		return err
	}
	if preview.Status == "current" {
		prompt.reportCurrentUpgrade(preview, settings)
		return nil
	}

	discovery := preview.SubmissionDiscovery
	askSending := discovery.ChoiceRequired && settings.approvedSending.host == ""
	if askSending {
		settings.approvedSending, err = prompt.chooseApprovedSending(discovery.SuggestedHost)
		if errors.Is(err, errSetupCanceled) {
			return errUpgradeCanceled
		}
		if err != nil {
			return err
		}
		preview, err = readUpgradePreview(directory, nil, settings)
		if err != nil {
			return err
		}
		if !discovery.stillApplies(preview, settings.approvedSending) {
			return errors.New("The installation changed. Review a new upgrade plan.")
		}
	}

	description := "Let setup create a recovery key, supply your own age key, or keep a folder with readable private data."
	if missing := tools.missing("age", "age-keygen"); len(missing) != 0 {
		description = "Missing for encrypted backups: " + strings.Join(missing, ", ") +
			". Choose encryption for setup help. An unencrypted folder leaves keys readable."
	}
	choices := []setupChoice{
		{"Cancel", "cancel"},
		{"Encrypted backup (recommended)", "automatic"},
		{"Encrypted age archive (use my key)", "encrypted"},
	}
	if preview.RequiresEncryptedBackup {
		description = "Changing approved sending requires an encrypted backup. Setup can help install the encryption tools if needed."
	} else {
		choices = append(choices, setupChoice{"Unencrypted backup folder", "unencrypted"})
	}
	choice, err := prompt.choose("Choose a backup for this upgrade", description, "cancel", choices)
	if errors.Is(err, errSetupCanceled) {
		return errUpgradeCanceled
	}
	if err != nil {
		return err
	}

	if choice == "automatic" || choice == "encrypted" {
		if err := tools.ensure(prompt, "age", "age-keygen"); err != nil {
			return err
		}
	}
	var backup *encryptedBackupPaths
	var generated *generatedBackup
	var applySignals chan os.Signal
	switch choice {
	case "cancel":
		return errUpgradeCanceled
	case "automatic":
		// Keep cleanup active from key generation through both approvals.
		// Arm forwarding now so a signal between approval and the host
		// command starting is either a cancellation or forwarded to it.
		applySignals = hostSignals()
		defer signal.Stop(applySignals)
		ctx, stop := signal.NotifyContext(prompt.ctx, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
		defer stop()
		prompt.ctx = ctx
		generated, err = prepareBackup(directory)
		if err != nil {
			return err
		}
		defer generated.finish(prompt)
		if ctx.Err() != nil {
			return errUpgradeCanceled
		}
		backup = &generated.paths
	case "encrypted":
		paths, err := prompt.encryptedBackupPaths()
		if errors.Is(err, errSetupCanceled) {
			return errUpgradeCanceled
		}
		if err != nil {
			return err
		}
		backup = &paths
	case "unencrypted":
		// The first plan already describes the folder backup.
	default:
		return errUpgradeCanceled
	}
	if backup != nil {
		preview, err = readUpgradePreview(directory, backup, settings)
		if err != nil {
			return err
		}
		if preview.Status == "current" {
			prompt.reportCurrentUpgrade(preview, settings)
			return nil
		}
	}

	if askSending && !discovery.stillApplies(preview, settings.approvedSending) {
		return errors.New("The installation changed. Review a new upgrade plan.")
	}
	prompt.heading("Review upgrade")
	prompt.row("Compose project", preview.Project)
	prompt.row("Install directory", preview.Directory)
	prompt.row("Services", strings.Join(preview.Services, ", "))
	if direct := preview.Direct; direct != nil {
		prompt.row("Compose files", strings.Join(direct.Files, ", "))
		prompt.row("Assistant address", direct.MCP)
		prompt.row("Sign-in address", direct.Issuer)
		prompt.row("Fixed proxy IP", direct.Address)
		prompt.row("Networks", directResources(direct.Networks))
		prompt.row("Volumes", directResources(direct.Volumes))
	}
	prompt.row("Current image", preview.CurrentImage)
	prompt.row("Upgrade image", preview.Image)
	if settings.chatPasskeys != "" {
		prompt.heading("ChatGPT passkey tests")
		prompt.reviewChatPasskeys(preview.ChatPasskeys)
	}
	if askSending && !settings.approvedSending.enablesSending() {
		prompt.row("Approved sending", "Off. Setup will remember this choice.")
	} else if settings.approvedSending.host != "" {
		prompt.heading("Approved sending")
		prompt.reviewApprovedSending(*preview.ApprovedSending, preview.ConnectionsURL)
	} else if saved := preview.ApprovedSending; saved != nil && saved.Enabled {
		prompt.row("Approved sending", "Keep "+safeTerminalText(saved.Host)+":465 and the current Sent setting")
	} else if saved != nil {
		prompt.row("Approved sending", "Keep off")
	}
	beforeChange := "before changing the image"
	if preview.CurrentImage == preview.Image {
		beforeChange = "before applying the settings"
	}
	if encrypted := preview.EncryptedBackup; encrypted != nil {
		prompt.row("Encrypted backup file", encrypted.Destination)
		prompt.row("Public age recipient", encrypted.Recipient)
		if generated != nil {
			prompt.row("Recovery key file", backup.recoveryIdentity)
			prompt.line("Save a protected copy of this new key file off the server before continuing. You need it to restore the backup. Never paste its contents into chat.")
		}
		prompt.line("Setup will write and verify an age-encrypted archive of the stopped installation " + beforeChange + ". Keep the recovery identity separate from the archive.")
	} else {
		prompt.row("Backup parent", preview.BackupParent)
		prompt.line("Setup will make and verify an unencrypted backup folder beside the install directory " + beforeChange + ". The private folder contains readable private keys and mailbox access.")
	}
	prompt.line("Ponsonby will be temporarily unavailable during the upgrade.")
	for _, warning := range preview.Warnings {
		prompt.line(safeTerminalText(warning))
	}
	if preview.RequiresEncryptedBackup && settings.approvedSending.enablesSending() {
		choice, err = prompt.choose("Confirm Mailcow submission safety?",
			"Check that the reviewed Mailcow endpoint requires SMTP authentication and grants no implicit relay access.", "no",
			[]setupChoice{{"No", "no"}, {"I verified both requirements", "yes"}})
		if errors.Is(err, errSetupCanceled) || (err == nil && choice != "yes") {
			return errUpgradeCanceled
		}
		if err != nil {
			return err
		}
	}
	if *preview.RequiresSignInConfirmation {
		choice, err = prompt.choose("Confirm server-wide sign-in?", "", "no",
			[]setupChoice{{"No", "no"}, {"Confirm server-wide sign-in", "yes"}})
		if errors.Is(err, errSetupCanceled) || (err == nil && choice != "yes") {
			return errUpgradeCanceled
		}
		if err != nil {
			return err
		}
	}
	adopt := preview.Direct != nil && preview.Direct.AdoptionRequired
	if adopt {
		if preview.CurrentImage == preview.Image {
			prompt.line("Setup will record these settings in compose.yaml. Your routing, storage and saved records stay in place.")
		} else {
			prompt.line("Setup will record these settings in compose.yaml and change the image. Your routing, storage and saved records stay in place.")
		}
		choice, err = prompt.choose("Use the installer for future upgrades?", "You still need to approve this upgrade separately.", "no",
			[]setupChoice{{"No", "no"}, {"Adopt this installation", "yes"}})
		if errors.Is(err, errSetupCanceled) || (err == nil && choice != "yes") {
			return errUpgradeCanceled
		}
		if err != nil {
			return err
		}
	} else if settings.chatPasskeys != "" || settings.approvedSending.host != "" {
		prompt.line("Setup will keep your other Compose settings.")
	} else {
		prompt.line("Setup will keep your settings. Your sign-in site will open Your connections from its home page.")
	}
	choice, err = prompt.choose("Apply this upgrade?", "", "no", []setupChoice{{"No", "no"}, {"Upgrade now", "yes"}})
	if errors.Is(err, errSetupCanceled) {
		return errUpgradeCanceled
	}
	if err != nil {
		return err
	}
	if choice != "yes" {
		return errUpgradeCanceled
	}
	args := []string{"upgrade-interactive", "--directory", directory, "--approve", preview.Approval}
	if *preview.RequiresSignInConfirmation {
		args = append(args, "--confirm-server-wide-sign-in", "yes")
	}
	args = settings.appendHostOptions(args)
	if adopt {
		args = append(args, "--adopt", "yes")
	}
	if backup != nil {
		args = append(args, backup.hostOptions()...)
	}
	if generated != nil {
		select {
		case <-applySignals:
			return errUpgradeCanceled
		default:
		}
		// An interrupted apply may have saved a backup even without a receipt.
		generated.keep = true
		return runHostWithSignals(args, nil, nil, applySignals)
	}
	return runHost(args, nil, nil)
}
