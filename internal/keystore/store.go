package keystore

import "github.com/c6svault/cli/internal/deviceidentity"
import "github.com/c6svault/cli/internal/releasechannel"

const (
	deviceIdentityService = "link.whitekiwi.c6s.cli.device-identity"
	vaultKeyService       = "link.whitekiwi.c6s.cli.vault"
	sessionService        = "link.whitekiwi.c6s.cli.session"
	remoteStateService    = "link.whitekiwi.c6s.cli.remote-state"
	remoteVaultService    = "link.whitekiwi.c6s.cli.remote-vault"
)

func NewPlatformStore(channel releasechannel.Channel) deviceidentity.Store {
	return platformStore{service: channel.KeychainService(deviceIdentityService)}
}

func NewVaultStore(channel releasechannel.Channel) deviceidentity.Store {
	return platformStore{service: channel.KeychainService(vaultKeyService)}
}

func NewSessionStore(channel releasechannel.Channel) deviceidentity.Store {
	return platformStore{service: channel.KeychainService(sessionService)}
}

func NewRemoteStateStore(channel releasechannel.Channel) deviceidentity.Store {
	return platformStore{service: channel.KeychainService(remoteStateService)}
}

func NewRemoteVaultStore(channel releasechannel.Channel) deviceidentity.Store {
	return platformStore{service: channel.KeychainService(remoteVaultService)}
}
