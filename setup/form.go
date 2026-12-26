// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"

	"charm.land/huh/v2"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"
)

var errSetupCanceled = errors.New("setup canceled before opening the setup page")

type setupPrompt struct {
	plain  bool
	width  int
	height int
	input  *bufio.Reader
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

func guided(host Inventory, plain bool, makePlan func(Config) (Plan, error)) (Plan, error) {
	width, height, _ := term.GetSize(int(os.Stdout.Fd()))
	prompt := setupPrompt{
		plain:  plain || (height > 0 && height < 14) || (width > 0 && width < 36),
		width:  width,
		height: height,
		input:  bufio.NewReader(os.Stdin),
	}
	config := host.Config
	config.RelayChecked = false
	config.EventsChecked = false

	prompt.heading("Ponsonby setup")
	prompt.line("Connect Ponsonby to Mailcow and check the settings before setup.")
	prompt.line("After review, open the setup page in your own browser. Enter OAuth credentials and choose permissions there.")
	if prompt.plain {
		prompt.line("Press Ctrl+C to cancel setup.")
	} else {
		prompt.line("Use the arrow keys to choose, Enter to continue, and Ctrl+C to cancel. Use --plain for line-by-line prompts.")
	}
	for _, warning := range host.Warnings {
		prompt.line("Check: " + warning)
	}
	if len(host.Networks) < 2 {
		return Plan{}, errors.New("setup needs existing local Docker bridges for Traefik and Mailcow")
	}

	mailEndpoints := map[string][2]string{
		"local": {"dovecot-mailcow", "nginx-mailcow"},
	}
	if config.Location != "" {
		mailEndpoints[config.Location] = [2]string{config.IMAPS, config.HTTPS}
	}
	if err := prompt.publicNames(&config); err != nil {
		return Plan{}, err
	}
	if err := prompt.mailcow(&config, mailEndpoints, false); err != nil {
		return Plan{}, err
	}
	if err := prompt.networks(&config, host.Networks, false); err != nil {
		return Plan{}, err
	}
	if len(host.Networks) > 2 || config.EventNetwork != "" {
		if err := prompt.events(&config, host.Networks); err != nil {
			return Plan{}, err
		}
	}
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		if err := prompt.browser(&config); err != nil {
			return Plan{}, err
		}
	}

	sections := []struct {
		label string
		edit  func() error
	}{
		{"public names", func() error {
			return prompt.publicNames(&config)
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
		{"browser connection", func() error {
			return prompt.browser(&config)
		}},
		{"advanced settings", func() error {
			return prompt.advanced(&config)
		}},
	}

	for {
		prompt.line("Checking the setup settings…")
		plan, err := makePlan(config)
		var next setupChoice
		if err != nil {
			prompt.heading("Settings need attention")
			prompt.line(err.Error())
			next = setupChoice{label: "Check again", value: "check"}
		} else {
			prompt.review(plan)
			next = setupChoice{label: "Continue to browser setup", value: "continue"}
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
		switch action, err := prompt.choose("Next step", "", "", options); {
		case err != nil:
			return Plan{}, err
		case action == "cancel":
			return Plan{}, errSetupCanceled
		case action == "check":
			continue
		case action == "continue":
			return plan, nil
		default:
			index, _ := strconv.Atoi(action)
			if err := sections[index].edit(); err != nil {
				return Plan{}, err
			}
		}
	}
}

func (p setupPrompt) publicNames(config *Config) error {
	p.heading("Public addresses")
	return p.fields(
		setupInput{"Ponsonby name", "Enter the DNS name your assistant will use, such as mcp.example.org.", &config.MCP, false},
		setupInput{"Sign-in name", "Enter a different DNS name, such as login.example.org. Point both names at Traefik.", &config.Issuer, false},
	)
}

func (p setupPrompt) advanced(config *Config) error {
	p.heading("Advanced settings")
	return p.fields(
		setupInput{"Install directory", "Use a new absolute path under an existing directory you can write to.", &config.Directory, false},
		setupInput{"Compose project", "Use a new name for Ponsonby's Docker services.", &config.Project, false},
		setupInput{"Traefik entry point", "Use the name Traefik has for incoming HTTPS connections.", &config.Entrypoint, false},
		setupInput{"Certificate resolver (optional)", "Leave blank if Traefik already has the HTTPS certificates.", &config.Resolver, true},
	)
}

func (p setupPrompt) mailcow(config *Config, endpoints map[string][2]string, edit bool) error {
	p.heading("Mailcow connection")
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
		p.line("Using Mailcow on this Docker host. You can change its addresses in the review menu.")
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
	p.heading("Docker networks and mail safety")
	if edit || config.ProxyNetwork == "" {
		var err error
		config.ProxyNetwork, err = p.choose("Traefik network", "Choose the Docker network Traefik uses to reach applications.", config.ProxyNetwork,
			networkChoices(networks, ""))
		if err != nil {
			return err
		}
	} else {
		p.line("Detected Traefik network: " + config.ProxyNetwork)
	}
	if edit || config.MailNetwork == "" || config.MailNetwork == config.ProxyNetwork {
		var err error
		config.MailNetwork, err = p.choose("Mailcow network", "Choose a different network that can reach both Mailcow addresses.", config.MailNetwork,
			networkChoices(networks, config.ProxyNetwork))
		if err != nil {
			return err
		}
	} else {
		p.line("Detected Mailcow network: " + config.MailNetwork)
	}
	return p.relayCheck(config)
}

func (p setupPrompt) relayCheck(config *Config) error {
	answer, err := p.choose("Mailcow safety check", "On the selected network, check that Mailcow requires sign-in before it will send mail.", "no", []setupChoice{
		{"I still need to check", "no"},
		{"I checked that this network cannot send mail without signing in", "yes"},
	})
	config.RelayChecked = answer == "yes"
	return err
}

func (p setupPrompt) events(config *Config, networks []string) error {
	p.heading("Event notifications")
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
	answer, err := p.choose("Notification network safety check",
		"Check that the network can look up names and open public HTTPS connections. Keep it separate from Mailcow, Traefik, Docker and other private services.",
		"no", []setupChoice{{"I still need to check", "no"}, {"I checked the network is dedicated and isolated", "yes"}})
	config.EventsChecked = answer == "yes"
	return err
}

func (p setupPrompt) browser(config *Config) error {
	p.heading("Browser connection")
	p.line("Keep this terminal open during setup. On a remote Docker host, open the page in a browser on your own computer through SSH port forwarding.")
	return p.fields(setupInput{
		"SSH destination (optional)",
		"Enter your SSH host alias or user@host to see a forwarding command. Leave blank if you already have a forward or are using this computer.",
		&config.SSH,
		true,
	})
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
			Description(p.wrapForm(field.description)).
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
	for _, choice := range choices {
		options = append(options, huh.NewOption(safeTerminalText(choice.label), choice.value))
	}
	height := 12
	if p.height > 0 {
		height = min(height, p.height-3)
	}
	if len(choices) < 5 {
		height = 0
	}
	field := huh.NewSelect[string]().Title(title).Description(p.wrapForm(description)).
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
	form.WithInput(os.Stdin).WithOutput(os.Stdout).WithShowHelp(true)
	if p.width > 0 {
		form.WithWidth(min(p.width, 78))
	}
	err := form.Run()
	switch {
	case errors.Is(err, huh.ErrUserAborted):
		return errSetupCanceled
	case err != nil:
		return errors.New("setup could not read the terminal")
	default:
		return nil
	}
}

func (p setupPrompt) readLine(label string) (string, error) {
	fmt.Fprint(os.Stdout, label)
	line, err := p.input.ReadString('\n')
	if err != nil {
		return "", errSetupCanceled
	}
	return strings.TrimSpace(line), nil
}

func (p setupPrompt) wrapForm(value string) string {
	if p.width == 0 {
		return value
	}
	return ansi.Wrap(value, min(p.width-5, 73), "")
}

func safeTerminalText(value string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
			return '�'
		}
		return character
	}, value)
}
