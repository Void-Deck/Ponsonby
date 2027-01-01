// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"

	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"golang.org/x/term"
)

var errSetupCanceled = errors.New("setup canceled")

type setupPrompt struct {
	ctx              context.Context
	plain            bool
	width            int
	height           int
	input            *bufio.Reader
	step, total      int
	section, summary string
}

type setupChoice struct {
	label string
	value string
}

type setupInput struct {
	label       string
	description string
	value       *string
	clearable   bool
}

func newSetupPrompt(plain bool) setupPrompt {
	width, height, _ := term.GetSize(int(os.Stdout.Fd()))
	prompt := setupPrompt{
		ctx:    context.Background(),
		plain:  plain || (height > 0 && height < 14) || (width > 0 && width < 36),
		width:  min(width, 76),
		height: height,
		input:  bufio.NewReader(os.Stdin),
	}
	if prompt.width == 0 {
		prompt.width = 76
	}
	return prompt
}

func guided(host Inventory, plain bool) error {
	prompt := newSetupPrompt(plain)
	// In a short menu a wrapped bridge name can scroll its selection
	// marker out of view. Use one consistent prompt style for the whole run.
	if prompt.compact() {
		for _, network := range host.Networks {
			if lipgloss.Width(network) > prompt.width-4 {
				prompt.plain = true
				break
			}
		}
	}
	config := host.Config
	config.RelayChecked = false
	config.EventsChecked = false
	config.ChatPasskeys = false

	if prompt.plain {
		prompt.heading("Ponsonby setup")
		prompt.line("Review and install Ponsonby from this terminal.")
		prompt.line("Press Ctrl+C to cancel setup.")
	}
	if prompt.plain || len(host.Networks) < 2 {
		prompt.reviewIngress(host.Ingress)
		for _, warning := range host.Warnings {
			prompt.line(warning)
		}
	}
	if len(host.Networks) < 2 {
		return errors.New("setup needs existing local Docker bridges for Traefik and Mailcow")
	}

	mailEndpoints := map[string][2]string{
		"local": {"dovecot-mailcow", "nginx-mailcow"},
	}
	if config.Location != "" {
		mailEndpoints[config.Location] = [2]string{config.IMAPS, config.HTTPS}
	}
	steps := []func() error{
		func() error { return prompt.publicNames(&config, host.Warnings, host.Ingress.Guidance) },
		func() error {
			if err := prompt.mailcow(&config, mailEndpoints, false); err != nil {
				return err
			}
			return prompt.networks(&config, host.Networks, false)
		},
	}
	if len(host.Networks) > 2 || config.EventNetwork != "" {
		steps = append(steps, func() error { return prompt.events(&config, host.Networks) })
	}
	enrollment := terminalEnrollment{redirect: assistantCallback, zone: "UTC"}
	steps = append(steps, func() error { return prompt.enrollment(&enrollment) })

	prompt.total = len(steps) + 1 // Include review, even if some steps did not apply.
	for i, step := range steps {
		prompt.step = i + 1
		if err := step(); err != nil {
			return err
		}
	}

	sections := []struct {
		label string
		edit  func() error
	}{
		{"public names", func() error {
			return prompt.publicNames(&config, nil, "")
		}},
		{"Mailcow connection", func() error {
			hadRelayCheck := config.RelayChecked
			if err := prompt.mailcow(&config, mailEndpoints, true); err != nil {
				return err
			}
			if hadRelayCheck {
				return prompt.relayCheck(&config)
			}
			return nil
		}},
		{"Docker networks and mail safety", func() error {
			return prompt.networks(&config, host.Networks, true)
		}},
		{"event notifications", func() error {
			return prompt.events(&config, host.Networks)
		}},
		{"server settings and credentials destination", func() error {
			return prompt.enrollment(&enrollment)
		}},
		{"advanced settings", func() error {
			return prompt.advanced(&config)
		}},
	}

	var recheckError error
	for {
		prompt.step = prompt.total
		var plan Plan
		err := recheckError
		recheckError = nil
		if err == nil {
			prompt.line("Checking your settings…")
			plan, err = enrollment.plan(config)
		}
		if errors.Is(err, errSetupCanceled) {
			return err
		}
		var next setupChoice
		if err != nil {
			prompt.reviewHeading("Settings need attention")
			prompt.line(err.Error())
			next = setupChoice{label: "Check again", value: "check"}
		} else {
			prompt.review(plan, host.Ingress, enrollment.credentialsFile)
			next = setupChoice{label: "Approve and install", value: "continue"}
		}
		options := []setupChoice{
			{label: "Choose what to do", value: ""},
			next,
		}
		for index, section := range sections {
			options = append(options, setupChoice{
				label: "Edit " + section.label,
				value: strconv.Itoa(index),
			})
		}
		options = append(options, setupChoice{label: "Cancel setup", value: "cancel"})
		if err == nil {
			options = append(options, setupChoice{label: "Edit ChatGPT passkey tests", value: "chat-passkeys"})
		}
		switch action, err := prompt.choose("Next step", "", "", options); {
		case err != nil:
			return err
		case action == "cancel":
			return errSetupCanceled
		case action == "check":
			continue
		case action == "chat-passkeys":
			prompt.step = 0
			enabled, err := prompt.editChatPasskeys(plan.ChatPasskeys)
			if err != nil {
				return err
			}
			config.ChatPasskeys = enabled
		case action == "continue":
			// Recheck before requesting secrets, then let apply recheck once
			// more after the operator has entered them.
			confirmed, err := enrollment.plan(config)
			if err != nil {
				recheckError = err
				continue
			}
			if confirmed.Approval != plan.Approval {
				recheckError = errors.New("The settings, server or networks changed after review. Review a fresh plan.")
				continue
			}
			return prompt.installEnrollment(enrollment, plan)
		default:
			prompt.step = 0 // Editing a section from review.
			index, _ := strconv.Atoi(action)
			if err := sections[index].edit(); err != nil {
				return err
			}
		}
	}
}

func (p setupPrompt) publicNames(config *Config, warnings []string, ingressGuidance string) error {
	p = p.stage("Public addresses")
	if !p.plain {
		p.summary = "Point both domains at Traefik."
		if ingressGuidance != "" {
			p.summary += "\n" + safeTerminalText(ingressGuidance)
		}
		for _, warning := range warnings {
			p.summary += "\n" + safeTerminalText(warning)
		}
	}
	mcp, issuer := config.MCP, config.Issuer
	err := p.fields(
		setupInput{"Ponsonby name", "Enter the domain your assistant will use, such as mcp.example.org.", &config.MCP, false},
		setupInput{"Sign-in name", "Enter a different domain for sign-in, such as login.example.org.", &config.Issuer, false},
	)
	if config.MCP != mcp || config.Issuer != issuer {
		config.ChatPasskeys = false
	}
	return err
}

func (p setupPrompt) advanced(config *Config) error {
	p = p.stage("Advanced settings")
	return p.fields(
		setupInput{"Install directory", "Use a new absolute path under an existing directory you can write to.", &config.Directory, false},
		setupInput{"Compose project", "Use a new name for Ponsonby's Docker services.", &config.Project, false},
		setupInput{"Traefik entry point", "Use the name Traefik has for incoming HTTPS connections.", &config.Entrypoint, false},
		setupInput{"Certificate resolver (optional)", "Leave blank if Traefik already has the HTTPS certificates.", &config.Resolver, true},
	)
}

func (p setupPrompt) mailcow(config *Config, endpoints map[string][2]string, edit bool) error {
	p = p.stage("Mailcow connection")
	location := config.Location
	if edit || location == "" {
		var err error
		location, err = p.choose("Where does Mailcow run?", "", location, []setupChoice{
			{"Choose a location", ""},
			{"On this Docker host", "local"},
			{"On a different host", "remote"},
		})
		if err != nil {
			return err
		}
	}
	config.Location = location
	saved := endpoints[location]
	config.IMAPS, config.HTTPS = saved[0], saved[1]
	if location == "local" && !edit {
		if p.plain {
			p.line("Using Mailcow on this Docker host. You can change its addresses in the review menu.")
		}
		return nil
	}
	imapsHelp := "Use the private Mailcow alias or another host name the relay can reach on port 993."
	httpsHelp := "Use the private Mailcow alias or another host name the relay can reach on port 443."
	if location == "remote" {
		imapsHelp = "Enter the full DNS name the relay can reach on port 993."
		httpsHelp = "Enter the full DNS name the relay can reach on port 443."
	}
	err := p.fields(
		setupInput{"Mailcow inbox server (IMAPS)", imapsHelp, &config.IMAPS, location == "local"},
		setupInput{"Mailcow web server (HTTPS)", httpsHelp, &config.HTTPS, location == "local"},
	)
	endpoints[location] = [2]string{config.IMAPS, config.HTTPS}
	return err
}

func (p setupPrompt) networks(config *Config, networks []string, edit bool) error {
	p = p.stage("Docker networks")
	if edit || config.ProxyNetwork == "" {
		var err error
		config.ProxyNetwork, err = p.choose("Traefik network", "Choose the Docker network Traefik uses to reach applications.", config.ProxyNetwork,
			networkChoices(networks, ""))
		if err != nil {
			return err
		}
	} else if p.plain {
		p.line("Detected Traefik network: " + config.ProxyNetwork)
	}
	if edit || config.MailNetwork == "" || config.MailNetwork == config.ProxyNetwork {
		var err error
		config.MailNetwork, err = p.choose("Mailcow network", "Choose a different network that can reach both Mailcow addresses.", config.MailNetwork,
			networkChoices(networks, config.ProxyNetwork))
		if err != nil {
			return err
		}
	} else if p.plain {
		p.line("Detected Mailcow network: " + config.MailNetwork)
	}
	return p.relayCheck(config)
}

func (p setupPrompt) relayCheck(config *Config) error {
	if !p.plain {
		p.section = "Mailcow connection"
		p.summary = p.setting("Mailcow", mailcowLocation(*config)) + "\n" +
			p.setting("Traefik network", config.ProxyNetwork) + "\n" +
			p.setting("Mailcow network", config.MailNetwork)
	}
	answer, err := p.choose("Mail safety check", "Check that Mailcow requires sign-in to send mail from this network.", "no", []setupChoice{
		{"I still need to check", "no"},
		{"I verified that sending mail requires sign-in", "yes"},
	})
	config.RelayChecked = answer == "yes"
	return err
}

func (p setupPrompt) events(config *Config, networks []string) error {
	p = p.stage("Notifications")
	const notificationsOff = "/"
	choices := []setupChoice{{"Leave notifications off", notificationsOff}}
	for _, name := range networks {
		if name != config.ProxyNetwork && name != config.MailNetwork {
			choices = append(choices, setupChoice{name, name})
		}
	}
	initial := config.EventNetwork
	if initial == "" {
		initial = notificationsOff
	}
	selected, err := p.choose("Notification network", "Leave notifications off, or choose an empty Docker network used only for notifications.", initial, choices)
	if err != nil {
		return err
	}
	config.EventsChecked = false
	if selected == notificationsOff {
		config.EventNetwork = ""
		return nil
	}
	config.EventNetwork = selected
	if !p.plain {
		p.summary = p.setting("Network", selected)
	}
	answer, err := p.choose("Notification network safety check",
		"Check that the network can look up names and open public HTTPS connections. Keep it separate from Mailcow, Traefik, Docker and other private services.",
		"no", []setupChoice{{"I still need to check", "no"}, {"I checked the network is dedicated and isolated", "yes"}})
	config.EventsChecked = answer == "yes"
	return err
}

func networkChoices(networks []string, exclude string) []setupChoice {
	choices := []setupChoice{{"Choose a Docker bridge", ""}}
	for _, name := range networks {
		if name != exclude {
			choices = append(choices, setupChoice{name, name})
		}
	}
	return choices
}

func (p setupPrompt) fields(fields ...setupInput) error {
	if p.plain {
		for _, field := range fields {
			p.line(field.label)
			p.line(field.description)
			if *field.value != "" {
				p.line("Current value: " + *field.value)
				if field.clearable {
					p.line("Press Enter to keep the value, or type - to clear it.")
				} else {
					p.line("Press Enter to keep the value.")
				}
			}
			value, err := p.readLine("> ")
			if err != nil {
				return err
			}
			switch {
			case value == "":
			case field.clearable && value == "-":
				*field.value = ""
			default:
				*field.value = value
			}
		}
		return nil
	}

	groups := make([]*huh.Group, 0, len(fields))
	for _, field := range fields {
		groups = append(groups, huh.NewGroup(huh.NewInput().
			Title(field.label).
			Description(field.description).
			Prompt("› ").
			Value(field.value)))
	}
	return p.run(huh.NewForm(groups...))
}

func (p setupPrompt) choose(title, description, initial string, choices []setupChoice) (string, error) {
	selected := initial
	if p.plain {
		p.line(title)
		if description != "" {
			p.line(description)
		}
		available := make([]setupChoice, 0, len(choices))
		defaultIndex := 0
		for _, choice := range choices {
			if choice.value == "" {
				continue
			}
			available = append(available, choice)
			p.line(fmt.Sprintf("  %d. %s", len(available), choice.label))
			if choice.value == initial {
				defaultIndex = len(available)
			}
		}
		for {
			label := "Choose a number"
			if defaultIndex != 0 {
				label = fmt.Sprintf("Choose a number [%d]", defaultIndex)
			}
			answer, err := p.readLine(label + ": ")
			if err != nil {
				return "", err
			}
			if answer == "" && defaultIndex != 0 {
				return available[defaultIndex-1].value, nil
			}
			index, err := strconv.Atoi(answer)
			if err == nil && index > 0 && index <= len(available) {
				return available[index-1].value, nil
			}
			p.line("Choose one of the available options.")
		}
	}

	options := make([]huh.Option[string], 0, len(choices))
	needsScroll := len(choices) > 6
	for _, choice := range choices {
		label := safeTerminalText(choice.label)
		options = append(options, huh.NewOption(label, choice.value))
		// Long network names wrap onto additional rows in the menu.
		if lipgloss.Width(label) > p.width-8 {
			needsScroll = true
		}
	}
	height := 0
	if needsScroll && len(choices) > 2 {
		height = 10
		if p.height > 0 {
			height = min(height, p.height-8)
		}
	}
	field := huh.NewSelect[string]().Title(title).Description(description).
		Height(height).Options(options...).Value(&selected).
		Validate(func(value string) error {
			if value == "" {
				return errors.New("choose an option to continue")
			}
			return nil
		})
	err := p.run(huh.NewForm(huh.NewGroup(field)))
	return selected, err
}

func (p setupPrompt) run(form *huh.Form) error {
	p.styleForm(form.WithInput(os.Stdin).WithOutput(os.Stdout))
	err := form.RunWithContext(p.ctx)
	switch {
	case p.ctx.Err() != nil || errors.Is(err, huh.ErrUserAborted):
		return errSetupCanceled
	case err != nil:
		return errors.New("setup could not read the terminal")
	default:
		return nil
	}
}

func (p setupPrompt) readLine(label string) (string, error) {
	fmt.Fprint(os.Stdout, label)
	if p.ctx.Done() == nil {
		return p.readAnswer()
	}
	// A terminal read can stay blocked after Ctrl+C. On interruption this
	// command exits after cleanup, without reading from the terminal again.
	answer := make(chan string, 1)
	go func() {
		defer close(answer)
		if line, err := p.readAnswer(); err == nil {
			answer <- line
		}
	}()
	select {
	case <-p.ctx.Done():
		return "", errSetupCanceled
	case line, ok := <-answer:
		if !ok {
			return "", errSetupCanceled
		}
		return line, nil
	}
}

func (p setupPrompt) readAnswer() (string, error) {
	line, err := p.input.ReadString('\n')
	if err != nil {
		return "", errSetupCanceled
	}
	return strings.TrimSpace(line), nil
}

func safeTerminalText(value string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
			return '�'
		}
		return character
	}, value)
}
