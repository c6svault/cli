package command

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/typedvault"
)

type itemSetOptions struct {
	field, kind, policy                                           string
	hasKind, hasPolicy, plainText, stripFinalNewline, createField bool
}

func parseItemSetOptions(args []string) (o itemSetOptions, ok bool) {
	var rest []string
	o.field, rest, ok = takeOption(args, "--field")
	valueStdin, rest := takeFlag(rest, "--value-stdin")
	o.stripFinalNewline, rest = takeFlag(rest, "--strip-final-newline")
	o.plainText, rest = takeFlag(rest, "--text")
	o.kind, rest, o.hasKind = takeOption(rest, "--kind")
	o.policy, rest, o.hasPolicy = takeOption(rest, "--agent-policy")
	o.createField, rest = takeFlag(rest, "--create-field")
	return o, ok && valueStdin && len(rest) == 0
}

func readItemSetValue(stdin io.Reader, strip bool) ([]byte, error) {
	value, err := io.ReadAll(io.LimitReader(stdin, maxStdinValue+1))
	if err != nil || len(value) > maxStdinValue {
		return nil, errors.New("field value could not be read or exceeds 1 MiB")
	}
	if strip {
		value = stripOneFinalNewline(value)
	}
	return value, nil
}

func hostedItemID(id string) bool {
	if len(id) != 30 || !strings.HasPrefix(id, "itm_") {
		return false
	}
	for _, c := range id[4:] {
		if !strings.ContainsRune("0123456789ABCDEFGHJKMNPQRSTVWXYZ", c) {
			return false
		}
	}
	return true
}

func localItemID(id string) bool {
	if len(id) != 28 || !strings.HasPrefix(id, "itm_") {
		return false
	}
	_, err := hex.DecodeString(id[4:])
	return err == nil
}

const remoteItemSetUsage = "usage: c6s item set <item> --remote --field <label-or-id> --value-stdin [--strip-final-newline] [--kind <kind>] [--agent-policy <policy>] [--create-field] [--json]"

type remoteSetResult struct {
	ID         string `json:"id"`
	FieldID    string `json:"fieldId"`
	FieldLabel string `json:"fieldLabel"`
	Revision   uint64 `json:"revision"`
	Changed    bool   `json:"changed"`
}

func runRemoteItemSet(args []string, machineReadable bool, stdin io.Reader, stdout, stderr io.Writer, profiles *account.FileStore, tokens deviceidentity.Store, service remoteItemService) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, remoteItemSetUsage)
		return 2
	}
	id := args[0]
	if localItemID(id) {
		fmt.Fprintln(stderr, "local item ID cannot use --remote; omit --remote for the local vault")
		return 2
	}
	o, ok := parseItemSetOptions(args[1:])
	if !ok || !hostedItemID(id) || o.plainText || (o.createField && !o.hasKind) {
		fmt.Fprintln(stderr, remoteItemSetUsage)
		return 2
	}
	// Validate all explicit input before credentials, fetching, or decryption.
	kind, policy := o.kind, o.policy
	if !o.hasKind {
		kind = "concealed"
	}
	if !o.hasPolicy {
		policy = "reference_only"
		if kind == "totp_seed" {
			policy = "never_agent"
		}
	}
	value, err := readItemSetValue(stdin, o.stripFinalNewline)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !utf8.Valid(value) || len(value) > 65_536 {
		fmt.Fprintln(stderr, "remote field value must be UTF-8 and at most 64 KiB")
		return 2
	}
	if !utf8.ValidString(o.field) {
		fmt.Fprintln(stderr, "field selector must be UTF-8")
		return 2
	}
	input := localvault.FieldInput{Label: o.field, Value: string(value), Kind: kind, AgentPolicy: policy, Sensitive: secretFieldKind(kind)}
	if err := localvault.ValidateFieldInput(input); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	profile, token, err := loadAuthenticatedProfile(profiles, tokens)
	if err != nil {
		writeAuthenticatedProfileError(stderr, err, machineReadable)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	items, err := service.Items(ctx, profile, string(token), id)
	if err != nil {
		writeRemoteItemReadError(stderr, machineReadable, err)
		return 1
	}
	item, result, err := changeRemoteFieldValue(items, id, o, string(value), rand.Reader)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if result.Changed {
		if err := service.Put(ctx, profile, string(token), item); err != nil {
			fmt.Fprintf(stderr, "remote field update failed: %s\n", remoteDeviceError(err))
			return 1
		}
	}
	if machineReadable {
		return encodeDeviceResult(stdout, stderr, result)
	}
	status := "Unchanged"
	if result.Changed {
		status = "Updated"
	}
	fmt.Fprintf(stdout, "%s remote item %s field %s (%s) at revision %d; changed=%t; the field value was not printed\n", status, result.ID, result.FieldID, result.FieldLabel, result.Revision, result.Changed)
	return 0
}

func secretFieldKind(kind string) bool {
	return kind == "concealed" || kind == "private_key" || kind == "totp_seed"
}

func changeRemoteFieldValue(items []typedvault.Item, id string, o itemSetOptions, value string, random io.Reader) (typedvault.Item, remoteSetResult, error) {
	fail := func(message string) (typedvault.Item, remoteSetResult, error) {
		return typedvault.Item{}, remoteSetResult{}, errors.New(message)
	}
	for _, source := range items {
		if source.ID != id {
			continue
		}
		item := source
		item.Sections = append([]typedvault.Section(nil), source.Sections...)
		si, fi, matches := -1, -1, 0
		for s := range item.Sections {
			item.Sections[s].Fields = append([]typedvault.Field(nil), source.Sections[s].Fields...)
			for f, candidate := range item.Sections[s].Fields {
				if candidate.ID == o.field || strings.EqualFold(candidate.Label, o.field) {
					si, fi = s, f
					matches++
				}
			}
		}
		if matches > 1 {
			return fail("remote field selector is ambiguous; use a unique field ID")
		}
		creating := matches == 0
		var selected typedvault.Field
		if creating {
			if !o.createField {
				return fail("remote field not found; use --create-field with --kind to add it")
			}
			if !o.hasKind {
				return fail("creating a remote field requires --kind")
			}
			if len(item.Fields()) >= 128 {
				return fail("remote item field limit reached")
			}
			selected = typedvault.Field{Label: strings.TrimSpace(o.field), Kind: o.kind, AgentPolicy: "reference_only", Sensitivity: "protected"}
			if selected.Kind == "totp_seed" {
				selected.AgentPolicy = "never_agent"
			}
		} else {
			selected = item.Sections[si].Fields[fi]
			if typedvault.IsGroupRole(selected.Role) {
				return fail("reserved group field; use the native Group editor")
			}
		}
		before := selected
		selected.Value = value
		if o.hasKind {
			selected.Kind = o.kind
			// An existing secret never becomes less sensitive as a side effect of set.
			if creating || selected.Sensitivity != "secret" {
				selected.Sensitivity = "protected"
			}
			if secretFieldKind(o.kind) {
				selected.Sensitivity = "secret"
			}
		}
		if o.hasPolicy {
			selected.AgentPolicy = o.policy
		}
		if selected.Kind != "totp_seed" && selected.OTPCodePolicy != "" {
			return fail("cannot change the kind of a field with an OTP code policy")
		}
		if err := localvault.ValidateFieldInput(localvault.FieldInput{Label: selected.Label, Value: selected.Value, Kind: selected.Kind, Sensitive: selected.Sensitivity == "secret", AgentPolicy: selected.AgentPolicy}); err != nil {
			return fail("remote field value, kind, or policy is invalid")
		}
		changed := creating || selected != before
		if changed {
			if item.Revision == ^uint64(0) {
				return fail("remote item revision is exhausted")
			}
			if creating {
				// Match local field ID generation while keeping randomness injectable.
				raw := make([]byte, 12)
				if _, err := io.ReadFull(random, raw); err != nil {
					return fail("generate remote field identifier")
				}
				selected.ID = "fld_" + hex.EncodeToString(raw)
				for _, field := range item.Fields() {
					if field.ID == selected.ID {
						return fail("remote field identifier collision")
					}
				}
				if len(item.Sections) == 0 {
					item.Sections = []typedvault.Section{{ID: "sec_main"}}
				}
				item.Sections[0].Fields = append(item.Sections[0].Fields, selected)
			} else {
				item.Sections[si].Fields[fi] = selected
			}
			item.Revision++
		}
		return item, remoteSetResult{ID: item.ID, FieldID: selected.ID, FieldLabel: selected.Label, Revision: item.Revision, Changed: changed}, nil
	}
	return fail("remote item not found; verify the hosted ID with item list --remote")
}
