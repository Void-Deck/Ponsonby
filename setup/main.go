// SPDX-License-Identifier: AGPL-3.0-only
// ponsonby-setup installs or upgrades Ponsonby on the local Docker host.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

const usage = `Ponsonby setup · Install, upgrade or recover on a Docker host

  ponsonby-setup                 Guide setup or manage an existing installation
  ponsonby-setup --plain         Use simple prompts
  ponsonby-setup --licenses      Show software notices
  ponsonby-setup manage [--directory ABS] [--plain]
  ponsonby-setup recovery [--plain]        Guide backup checks and offline recovery
  ponsonby-setup settings show [--directory ABS]   Show verified server settings as JSON
  ponsonby-setup status [--directory ABS]   Check installed services as JSON
  ponsonby-setup doctor [--directory ABS]   Also check public HTTPS as JSON
  ponsonby-setup check-updates [--directory ABS]
                                 Check GitHub for the stable release as JSON
  ponsonby-setup backup plan --directory ABS --backup-file ABS --recovery-identity ABS
  ponsonby-setup backup apply --directory ABS --backup-file ABS --recovery-identity ABS --approve HASH
  ponsonby-setup restart plan --directory ABS
  ponsonby-setup restart apply --directory ABS --approve HASH
  ponsonby-setup proxy plan --config FILE --proxy caddy|nginx --proxy-container NAME
  ponsonby-setup inspect         Show detected settings as JSON
  ponsonby-setup plan --config FILE --limits-file ABS
  ponsonby-setup apply --config FILE --limits-file ABS --registration-file ABS
                       --approve HASH --credentials-file NEW_ABS
  ponsonby-setup upgrade [--directory ABS] [--plain] [--chat-passkeys on|off]
                        [--submission-host HOST|off] [--provider-does-not-file-sent]
  ponsonby-setup upgrade plan --directory ABS [--chat-passkeys on|off]
                             [--submission-host HOST|off] [--provider-does-not-file-sent]
  ponsonby-setup upgrade apply --directory ABS --approve HASH [--confirm-server-wide-sign-in]
                              [--adopt] [--chat-passkeys on|off]
                              [--submission-host HOST|off] [--provider-does-not-file-sent]
  ponsonby-setup upgrade verify-backup --backup-file ABS --recovery-identity ABS
  ponsonby-setup restore plan --directory ABS --backup-file ABS --recovery-identity ABS
  ponsonby-setup restore apply --directory ABS --backup-file ABS --recovery-identity ABS --approve HASH
  ponsonby-setup recover plan --directory ABS --backup-file ABS --recovery-identity ABS --backup-sha256 SHA
  ponsonby-setup recover apply --directory ABS --backup-file ABS --recovery-identity ABS --backup-sha256 SHA --approve HASH

Management defaults to $HOME/ponsonby. Status compares images with this
installer. A different image may be older or newer. Doctor also checks
the public sign-in endpoints and any enabled submission route without
signing in. Check-updates reads public release
metadata anonymously. These commands leave the installation unchanged.

Use - for a JSON configuration on stdin. Inspect and plan make no changes
to Docker. Review the plan before using its approval hash. Keep the
limits and Mailcow registration in owner-only JSON files in private
directories. Choose an unused file in a private directory for the
assistant credentials. Guided setup reads the registration without echo.
Guided setup can offer missing packages on Debian and Ubuntu. Only an
explicit choice starts APT. Agent and recovery commands never install tools.
Guided upgrades default to $HOME/ponsonby. Choose Encrypted backup to let
setup prepare a recovery key and archive location with age and age-keygen.
Review the upgrade plan. If requiresServerWideSignInConfirmation is true,
confirm that every active Mailcow mailbox may sign in and approve its own
connection. Only then add --confirm-server-wide-sign-in. If false, sign-in
stays active and you can omit the flag.
New installations leave ChatGPT passkey tests off unless chatPasskeys is
true in the configuration or you turn it on in the setup review. Review
chatPasskeys.origin and chatPasskeys.issuer before approval. The choice
applies to every mailbox on that sign-in domain. Device verification is
still required and the test cannot send mail or grant permission to send.
To change this setting, use --chat-passkeys on or --chat-passkeys off in
both upgrade plan and apply. Omit it to keep the installed setting.
To change approved sending, use --submission-host with a private lower-case
Mailcow DNS name or the private IPv4 gateway suggested for both IMAP and
HTTPS. Setup checks port 465. Confirm it requires SMTP authentication
and gives the Mailcow network no implicit relay access. Use off to disable
approved sending and keep its history. The guided upgrade asks once if no
choice is saved. Agent upgrades keep the installed setting when you omit it.
With an explicit host, add --provider-does-not-file-sent only if Mailcow
never files a Sent copy for this route. Review approvedSending and
connectionsUrl. Use the same sending options in upgrade plan and apply,
and use an encrypted backup when changing the route. Protect the approval
volumes separately. Installer backups exclude them. Never snapshot or roll
back the anchor. Owners approve access and use a passkey to approve each send.
Anyone with an unused review link can read the draft and its recipients.
For a compatible direct Compose installation, review the direct settings.
Add --adopt to apply only when the plan requests one-time approval.
For an encrypted backup, add --backup-file ABS and --recovery-identity ABS
to both upgrade plan and apply. The identity must be a private age key file.
Use restore on the original stopped volumes. Use recover on a new
host with an empty installation directory and the separately saved backup
checksum. Both operations require local root access and leave services off.
Read the offline recovery guide and review the plan before applying it.
`

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--licenses" {
		licenses, err := resources.ReadFile("bundle/licenses.txt")
		if err != nil {
			fmt.Fprintln(os.Stderr, "Use the packaged installer to read license notices.")
			os.Exit(1)
		}
		fmt.Print(string(licenses))
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Print(usage)
		return
	}
	args := os.Args[1:]
	machine := usesJSON(args)
	if err := run(args, machine); err != nil {
		if !errors.Is(err, reportedFailure) {
			if machine {
				_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"status": "error", "message": err.Error()})
			} else {
				fmt.Fprintln(os.Stderr, err)
			}
		}
		os.Exit(1)
	}
}

func usesJSON(args []string) bool {
	if len(args) == 0 || args[0] == "--plain" || args[0] == "manage" || args[0] == "recovery" {
		return false
	}
	if args[0] == "upgrade" {
		return len(args) > 1 && (args[1] == "plan" || args[1] == "apply" || args[1] == "verify-backup")
	}
	return true
}

func privateTerminal() bool {
	return term.IsTerminal(0) && term.IsTerminal(1) && term.IsTerminal(2)
}

func run(args []string, machine bool) error {
	if len(args) > 0 {
		switch args[0] {
		case "backup":
			return runBackup(args[1:])
		case "restart":
			return runRestart(args[1:])
		case "proxy":
			if len(args) < 2 || args[1] != "plan" {
				return errors.New("Use proxy plan --config FILE --proxy caddy|nginx --proxy-container NAME.")
			}
			return runSetupAgent(append([]string{"proxy-plan"}, args[2:]...))
		case "settings":
			if len(args) < 2 || args[1] != "show" {
				return errors.New("Use settings show to check server settings.")
			}
			return runManagement("settings", args[2:])
		case "manage", "status", "doctor", "check-updates":
			return runManagement(args[0], args[1:])
		}
	}
	if len(args) > 0 && args[0] == "upgrade" {
		return runUpgrade(args[1:], machine)
	}
	if len(args) > 0 && args[0] == "recovery" {
		return runRecoveryMenu(args[1:])
	}
	if len(args) > 0 && (args[0] == "restore" || args[0] == "recover") {
		return runRestore(args[0], args[1:])
	}
	if !machine && (len(args) > 1 || !privateTerminal()) {
		return errors.New("Use a private terminal for guided setup, or run ponsonby-setup inspect for agent instructions.")
	}
	if machine {
		if args[0] != "inspect" && args[0] != "plan" && args[0] != "apply" {
			return errors.New("Choose manage, status, doctor, check-updates, restart, backup, inspect, plan, apply, proxy plan, upgrade, recovery, restore or recover. See --help.")
		}
		return runSetupAgent(args)
	}
	plain := len(args) == 1 || os.Getenv("TERM") == "dumb"
	if directory := defaultInstallDirectory(); hasComposeFile(directory) {
		return manageInstallation(directory, plain)
	}
	return startInstallation(plain)
}

func runSetupAgent(args []string) error {
	for i := 1; i+1 < len(args); i += 2 {
		if args[i] == "--config" && args[i+1] == "-" && term.IsTerminal(0) {
			return errors.New("Pipe settings into setup or pass the name of a JSON file.")
		}
	}
	return runHost(args, nil, nil)
}

func startInstallation(plain bool) error {
	if err := localPackages().checkSetupTools(newSetupPrompt(plain)); err != nil {
		return err
	}
	var inventory Inventory
	if err := runHost([]string{"inspect"}, nil, &inventory); err != nil {
		return err
	}
	err := guided(inventory, plain)
	if errors.Is(err, errSetupCanceled) {
		return errors.New("Setup canceled before installation began.")
	}
	return err
}
