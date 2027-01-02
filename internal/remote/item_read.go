package remote

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"

	"github.com/c6svault/cli/internal/account"
)

// itemViewHeader with metadataView asks for items without their values. A server that does
// not know it sends them in full. The Personal list then has up to maximumItemPage a page.
const (
	itemViewHeader  = "C6S-Item-View"
	metadataView    = "metadata"
	maximumItemPage = 500
	parallelReads   = 4
)

// distinctItemIDs leaves out what cannot name an item, so no other text gets into a path.
// It never returns nil.
func distinctItemIDs(itemIDs []string) []string {
	out := []string{}
	for _, id := range itemIDs {
		if validIdentifier(id, "itm_") && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// readEach calls read for every ID, a few at the same time, and keeps the order. A nil
// result is left out.
func readEach[T any](ctx context.Context, ids []string, read func(context.Context, string) (*T, error)) ([]T, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	found := make([]*T, len(ids))
	slots := make(chan struct{}, parallelReads)
	var group sync.WaitGroup
	for index, id := range ids {
		slots <- struct{}{}
		group.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			value, err := read(ctx, id)
			if err != nil {
				cancel(err) // The first error wins, and ends the other reads.
			}
			found[index] = value
		})
	}
	group.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	out := make([]T, 0, len(ids))
	for _, value := range found {
		if value != nil {
			out = append(out, *value)
		}
	}
	return out, nil
}

// encryptedItems reads the named live items of the Personal vault, each on its own. The
// envelopes are bound to the item's ID and revision, so a server cannot pass off another one.
// As with the whole list, it can only hold back an item or an update.
func (s *VaultService) encryptedItems(ctx context.Context, profile account.Profile, token string, connection VaultConnection, itemIDs []string, metadataOnly bool) ([]encryptedItem, error) {
	return readEach(ctx, distinctItemIDs(itemIDs), func(ctx context.Context, id string) (*encryptedItem, error) {
		url, err := endpoint(profile.Server, "/v1/vaults/"+connection.VaultID+"/items/"+id)
		if err != nil {
			return nil, err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, ErrRemoteRejected
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Accept", "application/json")
		if metadataOnly {
			request.Header.Set(itemViewHeader, metadataView)
		}
		nameKeys(request, connection.Generation)
		var item encryptedItem
		err = s.sendJSON(request, &item)
		if rejected, ok := errors.AsType[*Rejection](err); ok && rejected.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if item.ID != id || item.VaultID != connection.VaultID || item.Revision == 0 {
			return nil, ErrInvalidResponse
		}
		if item.Deleted {
			return nil, nil
		}
		return &item, nil
	})
}
