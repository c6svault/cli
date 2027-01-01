package releasechannel

import "fmt"

const (
	ProductionServer = "https://api.c6s.app"
	AlphaServer      = "https://c6s.alpha.whitekiwi.link"
)

type Channel string

const (
	Stable Channel = "stable"
	Beta   Channel = "beta"
	Dev    Channel = "dev"
)

func Parse(value string) (Channel, error) {
	channel := Channel(value)
	switch channel {
	case Stable, Beta, Dev:
		return channel, nil
	default:
		return "", fmt.Errorf("unsupported release channel %q", value)
	}
}

func (c Channel) Executable() string {
	switch c {
	case Beta:
		return "c6s-beta"
	case Dev:
		return "c6s-dev"
	default:
		return "c6s"
	}
}

func (c Channel) StateDirectory() string { return c.Executable() }

func (c Channel) DefaultServer() string {
	if c == Stable {
		return ProductionServer
	}
	return AlphaServer
}

func (c Channel) KeychainService(stableService string) string {
	if c == Stable {
		return stableService
	}
	return stableService + "." + string(c)
}
