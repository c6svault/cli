package command

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/c6svault/cli/internal/keystore"
)

func writeCredentialStoreError(stderr io.Writer, err error, machineReadable bool) bool {
	var access *keystore.AccessError
	if !errors.As(err, &access) {
		return false
	}
	message := "Local credential store is unavailable; inspect `c6s doctor`. Do not reset account or vault state."
	switch access.Code {
	case "secret_service_locked":
		message = "The existing Linux keyring is locked. The owner must unlock it in this caller's login session, then retry; do not repeat login, reset profiles or recreate device keys. Inspect c6s doctor."
	case "secret_service_no_session", "secret_service_unavailable":
		message = "Linux Secret Service is unavailable in this caller's Unix session. Use the intended user's existing session bus and keyring; no automatic startup or file fallback is enabled. Preserve account and vault state."
	case "secret_service_missing_collection":
		message = "Linux Secret Service has no persistent default collection. Configure the intended user's keyring before retrying; the CLI does not create or unlock a collection."
	case "secret_service_access_denied", "secret_service_interaction_required":
		message = "Linux Secret Service denied access or requires owner interaction. Inspect this caller's keyring/session; the CLI does not open prompts or change keyring policy. Preserve existing state."
	case "secret_service_invalid":
		message = "The Linux credential entry, collection or local lock is invalid or ambiguous. Preserve the existing keys and profiles and inspect c6s doctor; do not recreate credentials."
	case "secret_service_timeout":
		message = "The Linux credential operation timed out. Inspect the existing keyring and concurrent CLI caller before retrying; do not reset account or vault state."
	case "credential_store_access_denied":
		message = "Windows Credential Manager denied this user's credential operation; inspect c6s doctor and the intended caller context. Account and vault state have not been reset."
	case "credential_store_session_unavailable":
		message = "Windows has no credential session for this caller. Run the CLI in the intended user's logon context; do not repeat login or recreate credentials in a different account."
	case "credential_store_invalid":
		message = "The Windows credential operation or stored entry is invalid. Preserve the existing account and vault state and inspect the exact caller before retrying."
	case "keychain_locked":
		message = "macOS could not access the credential and reports this context's Keychain locked. This is not logout. Run `c6s doctor`; if the owner's terminal already works, inspect the failing background caller instead of repeating login or unlock. Do not reset state."
	case "keychain_interaction_required":
		message = "Keychain access requires interaction unavailable to this caller; inspect `c6s doctor` and the signed CLI's item permissions. Do not reset state or grant blanket access."
	case "keychain_access_denied", "keychain_cancelled":
		message = "Keychain access was denied or cancelled; verify the signed caller and allow only the intended access. Account and vault state have not been reset."
	case "keychain_missing", "keychain_invalid":
		message = "The default Keychain is missing or invalid; restore its availability before retrying. Do not recreate account or vault credentials."
	}
	if machineReadable {
		_ = json.NewEncoder(stderr).Encode(struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			Operation string `json:"operation"`
			OSStatus  int32  `json:"osStatus"`
		}{access.Code, message, access.Operation, access.OSStatus})
	} else {
		fmt.Fprintln(stderr, message)
	}
	return true
}
