// SPDX-License-Identifier: AGPL-3.0-only
// ponsonby-setup guides the operator through a first installation. The same
// versioned host checks and private wizard run for both people and agents.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

const usage = `Ponsonby setup · Install on a new Docker host

  ponsonby-setup                 Guided setup in this terminal
  ponsonby-setup --plain         Use simple prompts
  ponsonby-setup --licenses      Show software notices
  ponsonby-setup inspect         Show detected settings as JSON
  ponsonby-setup plan --config FILE
  ponsonby-setup apply --config FILE --approve HASH --code-file PATH

Use - for a JSON configuration on stdin. Inspect and plan make no changes
to Docker. Review the plan before using its approval hash. Choose a new
file inside a private directory for the one-time browser code. Keep the
installer running while the operator completes setup on their computer.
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
	machine := len(os.Args) > 1 && os.Args[1] != "--plain"
	if err := run(os.Args[1:], machine); err != nil {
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

func run(args []string, machine bool) error {
	if !machine && (len(args) > 1 || !term.IsTerminal(0) || !term.IsTerminal(1) || !term.IsTerminal(2)) {
		return errors.New("Use a private terminal for guided setup, or run ponsonby-setup inspect for agent instructions.")
	}
	if machine {
		if args[0] != "inspect" && args[0] != "plan" && args[0] != "apply" {
			return errors.New("Choose inspect, plan or apply. See --help.")
		}
		for i := 1; i+1 < len(args); i += 2 {
			if args[i] == "--config" && args[i+1] == "-" && term.IsTerminal(0) {
				return errors.New("Pipe settings into setup or pass the name of a JSON file.")
			}
		}
		return runHost(args, nil, nil)
	}
	var inventory Inventory
	if err := runHost([]string{"inspect"}, nil, &inventory); err != nil {
		return err
	}
	plan, err := guided(inventory, len(args) == 1 || os.Getenv("TERM") == "dumb", makePlan)
	if err != nil {
		return err
	}
	return runHost([]string{"interactive", "--approve", plan.Approval}, &plan.Config, nil)
}
