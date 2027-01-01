package command

import (
	"fmt"
	"io"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/mcp"
	"github.com/c6svault/cli/internal/releasechannel"
)

func runMCPWithProfiles(stdin io.Reader, stdout, stderr io.Writer, version string, channel releasechannel.Channel, selector string, profiles *account.FileStore) int {
	profiles.Select(selector)
	profile, err := profiles.Resolve("")
	if err != nil {
		fmt.Fprintln(stderr, accountError(err))
		return 1
	}
	if err := mcp.ServeForChannelProfile(stdin, stdout, stderr, version, channel, profile.ID); err != nil {
		fmt.Fprintf(stderr, "serve MCP: %v\n", err)
		return 1
	}
	return 0
}
