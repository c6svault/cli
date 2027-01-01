package actionintent

import "regexp"

// ShareLinkName is the one value an approved share request returns.
const ShareLinkName = "link"

var (
	shareRecipient = regexp.MustCompile("^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(\\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[a-z0-9-]+(\\.[a-z0-9-]+)+$")
	shareLink      = regexp.MustCompile(`^https://share\.c6svault\.com/share/#[A-Za-z0-9_-]{21}[AQgw]\.[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`)
)

// Share asks the approver to send an encrypted copy of one item to named mailboxes
// and return its link (RFC 0027). Without FieldIDs the copy has every field that can
// be shared; without MaxViews there is no view limit.
type Share struct {
	ItemID          string   `json:"itemId"`
	Revision        uint64   `json:"revision"`
	FieldIDs        []string `json:"fieldIds,omitzero"`
	Recipients      []string `json:"recipients"`
	MaxViews        *int64   `json:"maxViews,omitempty"`
	LifetimeSeconds int64    `json:"lifetimeSeconds"`
}

// ValidShareLink accepts only the exact link form, so a released value is safe to print.
func ValidShareLink(link string) bool { return shareLink.MatchString(link) }

// ValidShareRecipient reports whether an address has the form the approval binds.
func ValidShareRecipient(address string) bool {
	return len(address) <= 254 && shareRecipient.MatchString(address)
}

func validateShare(intent Intent) error {
	share := intent.Share
	if share == nil || intent.OTPSession != nil || intent.Changes != nil || intent.OrganizationActions != nil || !emptyProcess(intent.Process) ||
		intent.ApprovalTTLSeconds < 1 || intent.ApprovalTTLSeconds > 86400 || intent.ExecutionTTLSeconds < 1 || intent.ExecutionTTLSeconds > 86400 ||
		!changeItemID.MatchString(share.ItemID) || share.Revision == 0 || share.Revision > 1<<63-1 ||
		(share.FieldIDs != nil && len(share.FieldIDs) == 0) || len(share.FieldIDs) > 100 || len(share.Recipients) < 1 || len(share.Recipients) > 10 ||
		(share.MaxViews != nil && (*share.MaxViews < 1 || *share.MaxViews > 100)) || share.LifetimeSeconds < 300 || share.LifetimeSeconds > 2592000 {
		return ErrInvalidIntent
	}
	fields := map[string]bool{}
	for _, id := range share.FieldIDs {
		if id == "" || len(id) > 128 || fields[id] {
			return ErrInvalidIntent
		}
		fields[id] = true
	}
	for index, address := range share.Recipients {
		if !ValidShareRecipient(address) || (index > 0 && share.Recipients[index-1] >= address) {
			return ErrInvalidIntent
		}
	}
	return nil
}
