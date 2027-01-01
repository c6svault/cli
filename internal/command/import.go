package command

import (
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/c6svault/cli/internal/bitwardenimport"
)

type importResult struct {
	DryRun bool           `json:"dryRun"`
	Items  int            `json:"items"`
	Fields int            `json:"fields"`
	Kinds  map[string]int `json:"kinds"`
}

func runImport(args []string, stdin io.Reader, stdout, stderr io.Writer, service vaultService) int {
	machineReadable, args := takeFlag(args, "--json")
	yes, args := takeFlag(args, "--yes")
	if len(args) != 1 || args[0] != "bitwarden" {
		fmt.Fprintln(stderr, "usage: c6s import bitwarden [--yes] [--json] < bitwarden.json")
		return 2
	}
	parsed, err := bitwardenimport.Parse(stdin)
	if err != nil {
		if errors.Is(err, bitwardenimport.ErrUnsupportedItemType) || errors.Is(err, bitwardenimport.ErrUnsupportedPasskeys) {
			// This parser error contains only the item position and a fixed
			// unsupported-data diagnostic, never a source title or field value.
			fmt.Fprintln(stderr, err)
		} else {
			fmt.Fprintln(stderr, "Bitwarden import could not be validated")
		}
		return 1
	}
	result := importResult{DryRun: !yes, Items: len(parsed.Items), Fields: parsed.Fields, Kinds: parsed.Counts}
	if yes {
		if _, err := service.Import(parsed.Items); err != nil {
			writeVaultError(stderr, err, machineReadable)
			return 1
		}
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, result)
	}
	verb := "Would import"
	if yes {
		verb = "Imported"
	}
	fmt.Fprintf(stdout, "%s %d Bitwarden items with %d fields\n", verb, result.Items, result.Fields)
	kinds := make([]string, 0, len(result.Kinds))
	for kind := range result.Kinds {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		fmt.Fprintf(stdout, "  %s: %d\n", kind, result.Kinds[kind])
	}
	if !yes {
		fmt.Fprintln(stdout, "No values were written. Re-run with --yes after reviewing these counts.")
	}
	return 0
}
