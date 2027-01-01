// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

type Config struct {
	Location      string `json:"location"`
	Directory     string `json:"directory"`
	Project       string `json:"project"`
	MCP           string `json:"mcp"`
	Issuer        string `json:"issuer"`
	ProxyNetwork  string `json:"proxyNetwork"`
	MailNetwork   string `json:"mailNetwork"`
	EventNetwork  string `json:"eventNetwork"`
	IMAPS         string `json:"imaps"`
	HTTPS         string `json:"https"`
	Entrypoint    string `json:"entrypoint"`
	Resolver      string `json:"resolver"`
	SSH           string `json:"ssh"`
	RelayChecked  bool   `json:"relayChecked"`
	EventsChecked bool   `json:"eventsChecked"`
	ChatPasskeys  bool   `json:"chatPasskeys,omitempty"`
}

type Inventory struct {
	Config                      Config
	Networks, Warnings, Missing []string
	Ingress                     IngressObservation
}

type IngressObservation struct {
	Addresses, Proxies            []string
	AddressStatus, ListenerStatus string
	Listeners                     []IngressListener
	Guidance                      string
}

type IngressListener struct {
	Address, Owner string
	Port           int
}

type Plan struct {
	Config                   Config
	Warnings                 []string
	Approval, Image, Storage string
	Services                 []string
	Enrollment               EnrollmentReview
	ChatPasskeys             chatPasskeysReview `json:"chatPasskeys"`
}

type EnrollmentReview struct {
	Mailcow, MailcowCallback, AssistantCallback string
	Limits                                      calendarSettings
}

var pythonRequired = errors.New("Install Python 3.11 or newer on the Docker host.")

//go:embed bundle
var resources embed.FS

var reportedFailure = errors.New("setup reported a failure")

type hostProblem struct{ Message, Stage, Reason string }

func (problem *hostProblem) Error() string { return problem.Message }

func hostCommand(script string, args []string, input []byte) (*exec.Cmd, error) {
	if strings.HasPrefix(args[0], "restore-") || strings.HasPrefix(args[0], "recover-") {
		// Recovery runs as root. Use system tools and pass only the sudo identity.
		cmd := exec.Command("/usr/bin/python3", append([]string{"-I", "-B", script}, args...)...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		if uid, ok := os.LookupEnv("SUDO_UID"); ok {
			cmd.Env = append(cmd.Env, "SUDO_UID="+uid)
		}
		return cmd, nil
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		return nil, pythonRequired
	}
	cmd := exec.Command(python, append([]string{"-I", "-B", script}, args...)...)
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	} else if args[0] != "status" && args[0] != "doctor" && args[0] != "settings" &&
		!strings.HasPrefix(args[0], "restart-") && !strings.HasPrefix(args[0], "backup-") {
		cmd.Stdin = os.Stdin
	}
	return cmd, nil
}

func hostSignals() chan os.Signal {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	return stop
}

func runHost(args []string, input []byte, result any) error {
	stop := hostSignals()
	defer signal.Stop(stop)
	return runHostWithSignals(args, input, result, stop)
}

// The private directory exists only for the lifetime of a host command.
// The upgrade wizard manages its recovery files separately.
func runHostWithSignals(args []string, input []byte, result any, stop <-chan os.Signal) error {
	root, err := os.MkdirTemp("/tmp", "ponsonby-setup-")
	if err != nil {
		return errors.New("Setup needs space for a private temporary folder in /tmp.")
	}
	defer os.RemoveAll(root)
	bundle, err := fs.Sub(resources, "bundle")
	if err != nil || os.CopyFS(root, bundle) != nil {
		return errors.New("Could not prepare the bundled installer.")
	}
	cmd, err := hostCommand(filepath.Join(root, "host.py"), args, input)
	if err != nil {
		return err
	}
	var output bytes.Buffer
	if result != nil {
		cmd.Stdout = &output
	} else {
		cmd.Stdout = os.Stdout
		if args[0] == "terminal-install" || args[0] == "upgrade-interactive" {
			cmd.Stderr = os.Stderr
		}
	}
	// Forward each signal once, including when the entire terminal group
	// receives Ctrl+C. The host process settles any installation in progress.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	switch args[0] {
	case "upgrade-interactive", "terminal-install", "terminal-plan":
		select {
		case <-stop:
			if args[0] == "upgrade-interactive" {
				return errUpgradeCanceled
			}
			return errSetupCanceled
		default:
		}
	case "backup-plan", "backup-apply":
		select {
		case <-stop:
			return errBackupCanceled
		default:
		}
	case "restart-plan", "restart-apply":
		select {
		case <-stop:
			return errRestartCanceled
		default:
		}
	case "restore-apply", "recover-apply":
		select {
		case <-stop:
			return errRecoveryCanceled
		default:
		}
	}
	if err := cmd.Start(); err != nil {
		return pythonRequired
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case sig := <-stop:
		_ = cmd.Process.Signal(sig)
		err = <-done
		if args[0] == "terminal-plan" {
			return errSetupCanceled
		}
	case err = <-done:
		// A check and the interrupt can finish at the same time. Never
		// promote a canceled plan to the review or credentials prompt.
		if args[0] == "terminal-plan" {
			select {
			case <-stop:
				return errSetupCanceled
			default:
			}
		}
	}
	if err != nil {
		if result == nil && cmd.ProcessState.ExitCode() == 1 {
			return reportedFailure
		}
		var problem hostProblem
		if json.Unmarshal(output.Bytes(), &problem) == nil && problem.Message != "" {
			return &problem
		}
		return errors.New("Setup stopped. Check your installation before trying again.")
	}
	if result != nil && json.Unmarshal(output.Bytes(), result) != nil {
		return errors.New("Setup could not read the system checks.")
	}
	return nil
}
