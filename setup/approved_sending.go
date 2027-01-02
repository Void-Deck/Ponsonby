// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

const submissionOff = "off"

type approvedSendingRequest struct {
	host                    string
	providerDoesNotFileSent bool
}

type approvedSendingPreview struct {
	Enabled                 bool   `json:"enabled"`
	Host                    string `json:"host"`
	ProviderDoesNotFileSent bool   `json:"providerDoesNotFileSent"`
}

type submissionDiscovery struct {
	ChoiceRequired bool   `json:"choiceRequired"`
	SuggestedHost  string `json:"suggestedHost"`
}

func (initial submissionDiscovery) stillApplies(plan upgradePreview, request approvedSendingRequest) bool {
	// Losing a suggestion must never prevent an upgrade with sending off.
	return plan.Status == "ready" && plan.SubmissionDiscovery.ChoiceRequired &&
		(!request.enablesSending() || plan.SubmissionDiscovery == initial)
}

var (
	errSubmissionGateway = errors.New("Setup could not verify the submission address as the private Docker gateway used by IMAP and HTTPS.")
	dnsLabel             = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	numericDNSLabel      = regexp.MustCompile(`^[0-9]+$`)
)

func validLowerCaseDNSName(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return !numericDNSLabel.MatchString(labels[len(labels)-1])
}

// The host checks this address against the installation and the exact
// Docker network on plan, apply and verification. Only submission can use it.
func isPrivateIPv4Literal(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Is4() && ip.IsPrivate() && ip.String() == host
}

func validSubmissionDestination(host string) bool {
	return host != submissionOff && (validLowerCaseDNSName(host) || isPrivateIPv4Literal(host))
}

func validConnectionsURL(address string) bool {
	issuer, https := strings.CutPrefix(address, "https://")
	issuer, connections := strings.CutSuffix(issuer, "/authorize?view=connections")
	return https && connections && validLowerCaseDNSName(issuer)
}

func (request approvedSendingRequest) enablesSending() bool {
	return request.host != "" && request.host != submissionOff
}

func (request approvedSendingRequest) appendHostOptions(args []string) []string {
	if request.host == "" {
		return args
	}
	args = append(args, "--submission-host", request.host)
	if request.providerDoesNotFileSent {
		args = append(args, "--provider-does-not-file-sent", "yes")
	}
	return args
}

func (request approvedSendingRequest) matches(preview *approvedSendingPreview) bool {
	if preview == nil {
		return false
	}
	if request.host == submissionOff {
		return !preview.Enabled && preview.Host == "" && !preview.ProviderDoesNotFileSent
	}
	return preview.Enabled && preview.Host == request.host &&
		preview.ProviderDoesNotFileSent == request.providerDoesNotFileSent
}

func (p setupPrompt) reviewApprovedSending(preview approvedSendingPreview, connectionsURL string) {
	if !preview.Enabled {
		p.row("Approved sending", "Off")
		p.line("Turning off approved sending keeps approval and draft history.")
	} else {
		p.row("Mailcow submission", preview.Host+":465 (implicit TLS)")
		if preview.ProviderDoesNotFileSent {
			p.row("Private Sent copy", "Available with mailbox owner consent")
			p.line("Allow private Sent filing only if Mailcow never files a Sent copy for this submission route.")
		} else {
			p.row("Private Sent copy", "Off")
		}
		p.line("Each mailbox owner grants sending permission for their connection and uses a mailbox passkey to approve each message.")
		p.line("Anyone with an unused review link can read the draft and all recipients, including Bcc. Keep the link private.")
	}
	p.line("Protect the separate approval state and anchor volumes. Installer backups exclude both. Keep the anchor on independent durable storage and never snapshot or roll it back.")
	p.row("Your connections", connectionsURL)
}

func guidedApprovedSending(directory string, prompt setupPrompt) error {
	menu := prompt.stage("Approved sending")
	choice, err := menu.choose("Choose a setting to review",
		"Review the Mailcow submission route and backup before applying this setting.", "cancel", []setupChoice{
			{"Cancel", "cancel"},
			{"Review enabling or changing approved sending", "enable"},
			{"Review turning approved sending off", "off"},
		})
	if errors.Is(err, errSetupCanceled) || (err == nil && choice == "cancel") {
		return errUpgradeCanceled
	}
	if err != nil {
		return err
	}
	request := approvedSendingRequest{host: submissionOff}
	if choice == "enable" {
		preview, planErr := readUpgradePreview(directory, nil, upgradeSettings{})
		if errors.Is(planErr, errSubmissionGateway) {
			menu.line("The saved gateway could not be verified. Enter a reachable private Mailcow server name and review the Sent copy choice again.")
		} else if planErr != nil {
			return planErr
		}
		host := preview.SubmissionDiscovery.SuggestedHost
		if current := preview.ApprovedSending; current != nil && current.Enabled {
			if current.ProviderDoesNotFileSent {
				menu.line("Optional Sent copies are currently available. Keep this choice only if Mailcow still does not file its own copy.")
			}
			if isPrivateIPv4Literal(host) && host != current.Host {
				route, err := menu.choose("Which route should setup check?",
					"IMAP and HTTPS already use this private Docker gateway. Setup will verify the Mailcow certificate and greeting on port 465 before stopping services.",
					"cancel", []setupChoice{{"Cancel", "cancel"}, {"Use the private gateway " + host, "gateway"}, {"Review the saved server name or enter another", "manual"}})
				if err != nil || route == "cancel" {
					return errUpgradeCanceled
				}
				if route != "gateway" {
					host = current.Host
				}
			} else {
				host = current.Host
			}
		}
		request, err = menu.readApprovedSendingRequest(host)
		if errors.Is(err, errSetupCanceled) {
			return errUpgradeCanceled
		}
		if err != nil {
			return err
		}
	}
	return guidedUpgrade(directory, prompt, upgradeSettings{approvedSending: request})
}

func (p setupPrompt) chooseApprovedSending(host string) (approvedSendingRequest, error) {
	description := "Each mailbox owner decides whether to allow requests and must approve each message with a passkey. You can change this later in Manage Ponsonby."
	choices := []setupChoice{{"Keep sending off", "off"}, {"Enable approved sending", "enable"}}
	if host == "" {
		description += " Setup couldn’t identify a single Mailcow server. To enable sending, enter the private server name next."
	} else {
		if isPrivateIPv4Literal(host) {
			description += " IMAP and HTTPS use the private Docker gateway " + host + ". Setup will check the Mailcow certificate and greeting on port 465 before stopping services."
		} else {
			description += " Setup found " + host + " on your Mailcow network and will check its certificate and mail greeting before stopping services."
		}
		choices = append(choices, setupChoice{"Enter a different server name", "manual"})
	}
	choice, err := p.choose("Enable sending emails with passkey approval?", description, "off", choices)
	if err != nil {
		return approvedSendingRequest{}, err
	}
	switch choice {
	case "off":
		return approvedSendingRequest{host: submissionOff}, nil
	case "enable":
		if host != "" {
			return p.chooseSentFiling(host)
		}
	case "manual":
	default:
		return approvedSendingRequest{}, errUpgradeCanceled
	}
	return p.readApprovedSendingRequest("")
}

func (p setupPrompt) readApprovedSendingRequest(host string) (approvedSendingRequest, error) {
	for {
		if err := p.fields(setupInput{
			label:       "Private Mailcow submission host",
			description: "Use a private server name or the Docker gateway already used by both IMAP and HTTPS. Setup checks the Mailcow certificate on port 465.",
			value:       &host,
		}); err != nil {
			return approvedSendingRequest{}, err
		}
		if validSubmissionDestination(host) {
			break
		}
		p.line("Enter a lower-case DNS name or the verified private gateway without a port. To disable sending, use the menu’s off choice.")
	}
	return p.chooseSentFiling(host)
}

func (p setupPrompt) chooseSentFiling(host string) (approvedSendingRequest, error) {
	choice, err := p.choose("Allow optional private Sent filing?",
		"Choose this only if you verified that Mailcow never files a Sent copy for this submission route. Each mailbox owner must still approve filing.", "no",
		[]setupChoice{{"Leave private Sent filing off", "no"}, {"Mailcow never files a Sent copy. Allow optional filing", "yes"}})
	return approvedSendingRequest{host: host, providerDoesNotFileSent: choice == "yes"}, err
}
