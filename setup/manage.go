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
		{"Upgrade existing installation", "upgrade"},
		{"Start a new installation", "install"},
		{"Done", "done"},
		{"Cancel", "cancel"},
	}

	var result []string
	for {
		action, err := menu.choose("Choose what to do", "", "cancel", choices)
		if errors.Is(err, errSetupCanceled) || (err == nil && action == "cancel") {
			return errors.New("Setup canceled before any changes.")
		}
		if err != nil {
			return err
		}
		switch action {
		case "upgrade":
			return guidedUpgrade(directory, prompt)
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
			if prompt.plain {
				for _, line := range result {
					prompt.line(line)
				}
			} else {
				menu.summary = strings.Join(result, "\n")
			}
		}
	}
}

func installationSummary(report installationReport, err error) []string {
	if err != nil {
		return []string{safeTerminalText(err.Error())}
	}
	services := fmt.Sprintf("%d services healthy (%s).",
		len(report.Services), safeTerminalText(strings.Join(report.Services, ", ")))
	image := "The installed image differs from the image in this installer."
	if report.MatchesInstaller {
		image = "The installed image matches the image in this installer."
	}
	route := "Local checks only. Run diagnostics to check public HTTPS routes."
	if report.Route == "verified" {
		route = "Public HTTPS routes verified."
	}
	return []string{services, image, route}
}
