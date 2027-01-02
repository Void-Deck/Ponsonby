// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"fmt"
	"strings"
)

func manageInstallation(directory string, plain bool) error {
	prompt := newSetupPrompt(plain)
	menu := prompt.stage("Manage Ponsonby")
	choices := []setupChoice{
		{"System status", "status"},
		{"Run diagnostics", "doctor"},
		{"Check for updates", "check-updates"},
		{"Backup verification and recovery", "recovery"},
		{"Restart services", "restart"},
		{"Upgrade existing installation", "upgrade"},
		{"Start a new installation", "install"},
		{"Create an encrypted backup", "backup"},
		{"Server settings", "settings"},
		{"Done", "done"},
		{"Cancel", "cancel"},
		{"ChatGPT passkey tests", "chat-passkeys"},
		{"Approved sending", "approved-sending"},
	}

	var result []string
	for {
		action, err := menu.choose("Choose what to do", "", "cancel", choices)
		if errors.Is(err, errSetupCanceled) || (err == nil && action == "cancel") {
			return errors.New("Management canceled. Any completed actions remain in effect.")
		}
		if err != nil {
			return err
		}
		switch action {
		case "restart":
			result, err = prompt.restartServices(directory)
			if err != nil {
				return err
			}
		case "backup":
			return prompt.createBackup(directory)
		case "upgrade":
			return guidedUpgrade(directory, prompt, upgradeSettings{})
		case "chat-passkeys":
			return guidedChatPasskeys(directory, prompt)
		case "approved-sending":
			return guidedApprovedSending(directory, prompt)
		case "recovery":
			return guidedRecovery(directory, prompt)
		case "install":
			return startInstallation(plain)
		case "done":
			if !prompt.plain {
				for _, line := range result {
					prompt.line(line)
				}
			}
			return nil
		case "status", "doctor":
			if action == "status" {
				prompt.line("Checking the local installation…")
			} else {
				prompt.line("Checking the local installation and public HTTPS routes…")
			}
			report, err := checkInstallation(action, directory)
			result = installationSummary(report, err)
		case "settings":
			prompt.line("Checking local server settings…")
			result = settingsSummary(readServerSettings(directory))
		case "check-updates":
			prompt.line("Checking the local installation and GitHub’s public release metadata…")
			report, err := checkForUpdates(directory, nil)
			result = updateSummary(report, err)
		}
		if prompt.plain {
			for _, line := range result {
				prompt.line(line)
			}
		} else {
			menu.summary = strings.Join(result, "\n")
		}
	}
}

func installationSummary(report installationReport, err error) []string {
	if err != nil {
		return []string{safeTerminalText(err.Error())}
	}
	services := fmt.Sprintf("%d services healthy (%s).",
		len(report.Services), safeTerminalText(strings.Join(report.Services, ", ")))
	route := "Local checks only. Run diagnostics to check public HTTPS routes."
	if report.Route == "verified" {
		route = "Public HTTPS routes verified."
	}
	return []string{services, installerImageSummary(report.MatchesInstaller), route}
}

func updateSummary(report updateReport, err error) []string {
	if err != nil {
		return []string{safeTerminalText(err.Error())}
	}
	return []string{
		"GitHub lists stable release " + report.ReleaseTag + " with both installer assets.",
		installerImageSummary(report.MatchesInstaller),
		"Release metadata does not identify its image. Review the release before choosing an installer.",
		report.ReleaseURL,
	}
}

func installerImageSummary(matchesInstaller bool) string {
	if matchesInstaller {
		return "The installed image matches the image in this installer."
	}
	return "The installed image differs from the image in this installer."
}

func settingsSummary(settings serverSettingsReport, err error) []string {
	if err != nil {
		return []string{safeTerminalText(err.Error())}
	}
	delivery, storage := "disabled", "absent"
	if settings.EventDelivery {
		delivery = "enabled"
	}
	if settings.CalendarStorage {
		storage = "present"
	}
	return []string{
		"Installation type: " + settings.Layout,
		"Event delivery: " + delivery,
		"Calendar storage: " + storage,
		"This check does not show mailbox permissions or notification subscriptions.",
	}
}
