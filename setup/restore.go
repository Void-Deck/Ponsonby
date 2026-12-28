// SPDX-License-Identifier: AGPL-3.0-only
package main

import "errors"

func runRestore(args []string) error {
	if len(args) == 0 || (args[0] != "plan" && args[0] != "apply") {
		return errors.New("Choose restore plan or restore apply. See --help.")
	}
	if (len(args)-1)%2 != 0 {
		return errors.New("Supply a value for every restore option. See --help.")
	}
	command := args[0]
	required := map[string]func(string) bool{
		"--directory":         validUpgradePath,
		"--backup-file":       validUpgradePath,
		"--recovery-identity": validUpgradePath,
	}
	if command == "apply" {
		required["--approve"] = validUpgradeApproval
	}
	for i := 1; i < len(args); i += 2 {
		name, value := args[i], args[i+1]
		validate := required[name]
		if validate == nil || !validate(value) {
			return errors.New("Use each restore option once with an absolute path or the reviewed approval hash. See --help.")
		}
		delete(required, name)
	}
	if len(required) != 0 {
		return errors.New("Supply all required restore options. See --help.")
	}
	return runHost(append([]string{"restore-" + command}, args[1:]...), nil, nil)
}
