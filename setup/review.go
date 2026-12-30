// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

func mailcowLocation(config Config) string {
	if config.Location == "local" {
		return "On this Docker host"
	}
	return "On a different host"
}

func (p setupPrompt) review(plan Plan, ingress IngressObservation, credentialsFile string) {
	p.reviewHeading("Review setup")
	p.line("Review the installation before allowing setup to start services.")
	p.reviewIngress(ingress)
	config := plan.Config
	p.heading("Public addresses")
	p.row("Assistant", "https://"+config.MCP+"/mcp")
	p.row("Sign-in", "https://"+config.Issuer)
	p.row("Traefik entry point", config.Entrypoint)
	if config.Resolver == "" {
		p.row("Certificates", "Use existing Traefik certificates")
	} else {
		p.row("Certificate resolver", config.Resolver)
	}

	p.heading("Mailcow and networks")
	p.row("Mailcow", mailcowLocation(config))
	p.row("Traefik network", config.ProxyNetwork)
	p.row("Mailcow network", config.MailNetwork)
	p.row("Inbox · IMAPS 993", config.IMAPS)
	p.row("Web · HTTPS 443", config.HTTPS)
	p.line("You confirmed that sending mail requires sign-in.")
	if config.EventNetwork == "" {
		p.row("Notifications", "Off")
	} else {
		p.row("Notifications", config.EventNetwork)
		p.line("You confirmed the notification network is dedicated and isolated from private services.")
	}

	p.heading("Installation")
	p.row("Install directory", config.Directory)
	p.row("Compose project", config.Project)
	p.row("Services", strings.Join(plan.Services, ", "))
	p.row("Ponsonby image", plan.Image)
	p.row("Storage", plan.Storage)

	p.heading("OAuth registration")
	p.row("Mailcow certificate name", plan.Enrollment.Mailcow)
	p.row("Mailcow callback", plan.Enrollment.MailcowCallback)
	p.row("Assistant callback", plan.Enrollment.AssistantCallback)
	p.row("Private assistant credentials file", credentialsFile)

	p.heading("Installation limits")
	for _, permission := range permissionChoices {
		if string(plan.Enrollment.Limits[permission.value]) == "true" {
			p.row(permission.label, permission.value)
		}
	}
	p.line("All other permissions are off. Each mailbox holder approves access separately.")
	for _, setting := range []setupChoice{
		{"Archive folder", "archive_path"},
		{"Drafts folder", "draft_path"},
		{"Calendar and task time zone", "zone"},
	} {
		var value string
		if json.Unmarshal(plan.Enrollment.Limits[setting.value], &value) == nil {
			p.row(setting.label, value)
		}
	}
	for _, warning := range plan.Warnings {
		p.line("• " + warning)
	}
}

func (p setupPrompt) reviewIngress(ingress IngressObservation) {
	if ingress.Guidance == "" {
		return
	}
	p.heading("Public HTTPS on this host")
	if ingress.AddressStatus == "unavailable" {
		p.line("Could not list local addresses.")
	} else if len(ingress.Addresses) == 0 {
		p.line("No non-loopback addresses observed.")
	} else {
		p.row("Observed addresses", strings.Join(ingress.Addresses[:min(4, len(ingress.Addresses))], ", "))
	}
	if ingress.ListenerStatus == "unavailable" {
		p.line("Could not fully check host listeners on TCP 80 and 443.")
	} else if len(ingress.Listeners) == 0 {
		p.line("No TCP bindings on ports 80 or 443 observed.")
	}
	for _, listener := range ingress.Listeners[:min(4, len(ingress.Listeners))] {
		address := net.JoinHostPort(listener.Address, strconv.Itoa(listener.Port))
		p.row("Observed TCP binding", address+" ("+listener.Owner+")")
	}
	if len(ingress.Addresses) > 4 || len(ingress.Listeners) > 4 {
		p.line("Run ponsonby-setup inspect to see the full observations.")
	}
	if len(ingress.Proxies) > 0 {
		p.row("Proxy hints", strings.Join(ingress.Proxies, ", "))
	}
	p.line(ingress.Guidance)
}

func (p setupPrompt) reviewHeading(title string) {
	if p.plain {
		p.heading(title)
	} else {
		lipgloss.Fprintln(os.Stdout, "\n"+p.banner(title))
	}
}

func (p setupPrompt) heading(text string) {
	fmt.Fprintln(os.Stdout)
	if p.plain {
		p.line(text)
	} else {
		lipgloss.Fprintln(os.Stdout, badge.Render(" "+text+" "))
	}
}

func (p setupPrompt) row(label, value string) {
	lipgloss.Fprintln(os.Stdout, p.setting(label, value))
}

func (p setupPrompt) line(text string) {
	fmt.Fprintln(os.Stdout, ansi.Wrap(safeTerminalText(text), p.width, ""))
}
