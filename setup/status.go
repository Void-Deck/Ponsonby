// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

type installationReport struct {
	Status           string   `json:"status"`
	Services         []string `json:"services"`
	CurrentImage     string   `json:"currentImage"`
	InstallerImage   string   `json:"installerImage"`
	MatchesInstaller bool     `json:"matchesInstaller"`
	Route            string   `json:"route"`
}

// Only report a failing role when the host identified a known service.
type installationProblem struct {
	Status  string `json:"status"`
	Check   string `json:"check"`
	Role    string `json:"role,omitempty"`
	Stage   string `json:"stage,omitempty"`
	Message string `json:"message"`
}

func (p *installationProblem) Error() string { return p.Message }

func runManagement(command string, args []string) error {
	var directory string
	var plain bool
	for len(args) > 0 {
		switch {
		case args[0] == "--directory" && len(args) >= 2 && directory == "" && validUpgradePath(args[1]):
			directory, args = args[1], args[2:]
		case args[0] == "--plain" && !plain && command == "manage":
			plain, args = true, args[1:]
		default:
			return errors.New("Check the options. Use --directory once with an absolute installation path.")
		}
	}
	if directory == "" {
		directory = defaultInstallDirectory()
	}
	if directory == "" || directory == "/" || filepath.Clean(directory) != directory {
		return errors.New("Use --directory with the full path to the installation folder.")
	}
	if command == "manage" {
		if !privateTerminal() {
			return errors.New("Open the menu in a private terminal. For JSON commands, run ponsonby-setup --help.")
		}
		if !hasComposeFile(directory) {
			return errors.New("No installation found. Choose the directory containing compose.yaml.")
		}
		return manageInstallation(directory, plain || os.Getenv("TERM") == "dumb")
	}
	if command == "settings" {
		return writeManagementReport(readServerSettings(directory))
	}
	if command == "check-updates" {
		report, err := checkForUpdates(directory, nil)
		return writeManagementReport(report, err)
	}
	report, err := checkInstallation(command, directory)
	return writeManagementReport(report, err)
}

func writeManagementReport(report any, err error) error {
	if err != nil {
		var problem *installationProblem
		if errors.As(err, &problem) {
			_ = json.NewEncoder(os.Stdout).Encode(problem)
			return reportedFailure
		}
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(report) != nil {
		return reportedFailure
	}
	return nil
}

const sha256DigestPattern = `sha256:[a-f0-9]{64}`

var imagePin = regexp.MustCompile(`^(ghcr\.io/void-deck/ponsonby-server@)?` + sha256DigestPattern + `$`)

type installationObservation struct {
	installationReport
	Layout          string
	CalendarStorage *bool
	Check           string
	Stage           string
	Service         string
}

func checkInstallation(command, directory string) (installationReport, error) {
	result, err := observeInstallation(command, directory)
	return result.installationReport, err
}

// Only the two supported service sets and image pins may reach either display.
// Never relay a Docker diagnostic or a host-supplied service name verbatim.
func observeInstallation(command, directory string) (installationObservation, error) {
	var result, empty installationObservation
	unverified := errors.New("Could not verify this installation. Check the installation folder and Docker access.")
	if err := runHost([]string{command, "--directory", directory}, nil, &result); err != nil {
		if errors.Is(err, pythonRequired) {
			return empty, err
		}
		return empty, unverified
	}
	roles := []string{"event-delivery", "mail-link", "mcp", "ponsonby", "sign-in"}
	if result.Status == "error" {
		problem := &installationProblem{Status: "error", Check: result.Check}
		switch result.Check {
		case "installation":
			problem.Message = "Check the private installation folder, its owner and the supported Compose files."
		case "docker":
			problem.Message = "Check access to local Docker and the system-wide Compose plugin."
		case "services":
			problem.Message = "Check that all expected services are running and match the installation."
			if slices.Contains(roles, result.Service) {
				problem.Role = result.Service
				problem.Message = "Check the health and configuration of the " + result.Service + " service."
			}
		case "submission":
			advice := map[string]string{
				"dns":      "The relay could not resolve the submission server name. Check the private route under Approved sending.",
				"tcp":      "The relay could not reach the submission server. Check the route to port 465.",
				"tls":      "The secure connection failed. Check the certificate for the enrolled Mailcow name.",
				"greeting": "Check that Mailcow gives an SMTP greeting over TLS on port 465.",
				"unknown":  "Could not verify approved sending. Check the relay, destination and installed version.",
			}
			message, known := advice[result.Stage]
			if !known || command != "doctor" {
				return empty, unverified
			}
			problem.Stage, problem.Message = result.Stage, message
		case "route":
			problem.Message = "Public HTTPS checks failed. Check DNS, certificates and proxy routing."
		default:
			return empty, unverified
		}
		return empty, problem
	}
	route := "unchecked"
	if command == "doctor" {
		route = "verified"
	}
	if result.Status != "healthy" || result.Route != route || result.Check != "" || result.Stage != "" || result.Service != "" ||
		!imagePin.MatchString(result.CurrentImage) || !imagePin.MatchString(result.InstallerImage) ||
		result.MatchesInstaller != (result.CurrentImage == result.InstallerImage) ||
		(!slices.Equal(result.Services, roles) && !slices.Equal(result.Services, roles[1:])) {
		return empty, unverified
	}
	return result, nil
}

// Keep the settings output independent of the status and diagnostics formats.
type serverSettingsReport struct {
	Status          string `json:"status"`
	Layout          string `json:"layout"`
	EventDelivery   bool   `json:"eventDelivery"`
	CalendarStorage bool   `json:"calendarStorage"`
}

func readServerSettings(directory string) (serverSettingsReport, error) {
	local, err := observeInstallation("settings", directory)
	if err != nil {
		return serverSettingsReport{}, err
	}
	if (local.Layout != "wizard" && local.Layout != "direct") || local.CalendarStorage == nil {
		return serverSettingsReport{}, errors.New("Could not verify the installed server settings.")
	}
	return serverSettingsReport{
		Status:          "verified",
		Layout:          local.Layout,
		EventDelivery:   slices.Contains(local.Services, "event-delivery"),
		CalendarStorage: *local.CalendarStorage,
	}, nil
}
