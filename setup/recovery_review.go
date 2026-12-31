// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

func confirmRecovery(action string, plan recoveryReceipt, prompt setupPrompt) error {
	heading, question, apply := "Review original-host restore", "Apply this offline restore?", "Restore now"
	if action == "recover" {
		heading, question, apply = "Review replacement-host recovery", "Apply this replacement recovery?", "Recover now"
	}
	prompt.heading(heading)
	prompt.row("Installation directory", plan.Directory)
	prompt.row("Compose project", plan.Project)
	prompt.row("Archived image", plan.Image)
	prompt.row("Backup SHA-256", plan.BackupDigest)
	if action == "restore" {
		prompt.row("Current image", plan.CurrentImage)
		prompt.line("Setup will overwrite changed existing files in the original volumes and restore the archived Compose configuration.")
		prompt.line("Changed files per volume role")
		for _, role := range slices.Sorted(maps.Keys(plan.Changes)) {
			prompt.row(role, fmt.Sprint(plan.Changes[role]))
		}
		prompt.line("Compare the checksum with your independent record or confirm the archive came directly from trusted backup storage.")
		prompt.row("Plan approval", plan.Approval)
		prompt.line("Keep the approval privately. You may need it to finish an interrupted restore with the CLI.")
	} else {
		prompt.line("Setup will create fresh volumes, restore the archived files and write compose.yaml in the empty directory.")
	}
	for _, warning := range plan.Warnings {
		prompt.line(warning)
	}
	// Keep the complete plan in scrollback while the approval is open.
	prompt.section, prompt.summary = "", ""
	answer, err := prompt.choose(question, "", "cancel", []setupChoice{{"Cancel", "cancel"}, {apply, "apply"}})
	if errors.Is(err, errSetupCanceled) || prompt.ctx.Err() != nil || (err == nil && answer != "apply") {
		return errRecoveryCanceled
	}
	return err
}

func recoveryFailure(action string, applying bool, err error) error {
	var problem *hostProblem
	detail := ""
	if errors.As(err, &problem) {
		detail = recoveryFailureDetail(problem.Stage, problem.Reason)
		switch problem.Stage {
		case "tools":
			detail += " Check the trusted system copies of age and age-keygen."
		case "identity":
			detail += " Check the separate age identity file and its ownership and permissions."
		case "prerequisites", "engine":
			detail += " Check the local Linux AMD64 Docker engine, system Compose plugin and OpenSSL."
		case "approval":
			detail += " Compare the archive and target with the reviewed plan before doing anything else."
		}
	}
	if !applying {
		return errors.New("Could not verify the recovery plan." + detail + " Keep the project offline and check the CLI recovery guide.")
	}
	keep := " Keep the project offline. Preserve the archive, volumes and any restore progress files. Follow the interrupted restore instructions before attempting to continue."
	if action == "recover" {
		keep = " Keep the host offline. Preserve the archive, any new volumes and the recovery marker if present. Review them before trying again."
	}
	return errors.New("Recovery completion was not confirmed." + detail + keep)
}

func recoveryFailureDetail(stage, reason string) string {
	stages := []string{"installation", "settings", "tools", "identity", "prerequisites", "images", "storage", "volumes",
		"inventory", "enrollment", "ciphertext", "archivedSettings", "archivedImage", "members", "archive", "approval",
		"progress", "applying", "completion", "engine", "target", "reservation", "files", "compose"}
	reasons := []string{"changed", "layout", "ledger", "key", "private", "interrupted", "unavailable", "access", "missing",
		"invalid", "unknown", "quarantined", "checksum", "directory", "refused"}
	if !slices.Contains(stages, stage) || !slices.Contains(reasons, reason) {
		return ""
	}
	return " Stage " + stage + ", reason " + reason + "."
}
