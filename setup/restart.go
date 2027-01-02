// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

type restartReport struct {
	Status       string   `json:"status"`
	Services     []string `json:"services"`
	CurrentImage string   `json:"currentImage"`
	Approval     string   `json:"approval,omitempty"`
	Downtime     bool     `json:"downtime,omitempty"`
	Route        string   `json:"route,omitempty"`
}

var errRestartCanceled = errors.New("Restart canceled before making changes.")
var uncertainRestart = errors.New("Restart could not be confirmed. Check service state with status and public HTTPS with doctor before taking further action. Do not repeat the command.")

func runRestart(args []string) error {
	usage := errors.New("Use restart plan --directory ABS or restart apply --directory ABS --approve HASH.")
	if len(args) < 3 || len(args)%2 != 1 || (args[0] != "plan" && args[0] != "apply") {
		return usage
	}
	var directory, approval string
	for i := 1; i < len(args); i += 2 {
		value := args[i+1]
		switch args[i] {
		case "--directory":
			if directory != "" || !validUpgradePath(value) || value == "/" || filepath.Clean(value) != value {
				return usage
			}
			directory = value
		case "--approve":
			if args[0] != "apply" || approval != "" || !validUpgradeApproval(value) {
				return usage
			}
			approval = value
		default:
			return usage
		}
	}
	if directory == "" || (args[0] == "apply" && approval == "") {
		return usage
	}
	stop := hostSignals()
	defer signal.Stop(stop)
	result, err := restartInstallation(directory, approval, stop)
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		return reportedFailure
	}
	return nil
}

func restartInstallation(directory, approval string, stop <-chan os.Signal) (restartReport, error) {
	var response struct {
		restartReport
		Check string
	}
	var empty restartReport
	command := []string{"restart-plan", "--directory", directory}
	fallback := errors.New("Could not verify the installation. Check local Docker and Compose access and run status.")
	if approval != "" {
		command[0] = "restart-apply"
		command = append(command, "--approve", approval)
		fallback = uncertainRestart
	}
	if err := runHostWithSignals(command, nil, &response, stop); err != nil {
		if errors.Is(err, pythonRequired) || errors.Is(err, errRestartCanceled) {
			return empty, err
		}
		return empty, fallback
	}
	if response.Status == "error" {
		switch response.Check {
		case "approval":
			return empty, errors.New("The restart plan no longer matches. No services stopped. Review a new plan.")
		case "route":
			return empty, errors.New("Public HTTPS checks failed before downtime. Check the routes with doctor.")
		case "installation", "services":
			return empty, errors.New("Could not verify this installation. Check the folder and service health with status before planning a restart.")
		case "stop", "start":
			return empty, errors.New("Some services may be stopped. Inspect the original containers before starting any services. Do not repeat the restart.")
		case "verification":
			return empty, errors.New("The original containers started, but verification failed. Run doctor to check local status, public HTTPS and any enabled submission route.")
		}
		return empty, fallback
	}
	if response.Check != "" || !response.hasInstalledServices() {
		return empty, fallback
	}
	if approval == "" {
		if response.Status != "ready" || !response.Downtime || !validUpgradeApproval(response.Approval) || response.Route != "" {
			return empty, fallback
		}
	} else if response.Status != "restarted" || response.Route != "verified" || response.Approval != "" || response.Downtime {
		return empty, fallback
	}
	return response.restartReport, nil
}

func (p setupPrompt) restartServices(directory string) ([]string, error) {
	stop := hostSignals()
	defer signal.Stop(stop)
	ctx, stopPrompt := signal.NotifyContext(p.ctx, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stopPrompt()
	p.ctx = ctx
	plan, err := restartInstallation(directory, "", stop)
	if ctx.Err() != nil || errors.Is(err, errRestartCanceled) {
		return nil, errRestartCanceled
	}
	if err != nil {
		return []string{err.Error()}, nil
	}
	summary := strings.Join([]string{
		"Connections will be unavailable while the original containers restart.",
		"Services: " + strings.Join(plan.Services, ", "),
		"Installed image: " + plan.CurrentImage,
	}, "\n")
	action, err := p.choose("Restart this installation?", summary, "cancel", []setupChoice{
		{"Cancel", "cancel"}, {"Restart these services", "restart"},
	})
	if ctx.Err() != nil || errors.Is(err, errSetupCanceled) {
		return nil, errRestartCanceled
	}
	if err == nil && action != "restart" {
		return []string{"Restart canceled. No services stopped."}, nil
	}
	if err != nil {
		return nil, err
	}
	p.line("Checking the plan, restarting the selected services and verifying public HTTPS…")
	if _, err := restartInstallation(directory, plan.Approval, stop); err != nil {
		return nil, err
	}
	return []string{"Services restarted. Local health and public HTTPS checks passed."}, nil
}

func (r restartReport) hasInstalledServices() bool {
	roles := []string{"event-delivery", "mail-link", "mcp", "ponsonby", "sign-in"}
	return imagePin.MatchString(r.CurrentImage) &&
		(slices.Equal(r.Services, roles) || slices.Equal(r.Services, roles[1:]))
}
