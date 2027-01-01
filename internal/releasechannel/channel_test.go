package releasechannel

import "testing"

func TestChannelIsolation(t *testing.T) {
	tests := []struct {
		channel    Channel
		executable string
		service    string
		server     string
	}{
		{Stable, "c6s", "link.whitekiwi.c6s.cli.session", ProductionServer},
		{Beta, "c6s-beta", "link.whitekiwi.c6s.cli.session.beta", AlphaServer},
		{Dev, "c6s-dev", "link.whitekiwi.c6s.cli.session.dev", AlphaServer},
	}
	for _, test := range tests {
		if got := test.channel.Executable(); got != test.executable {
			t.Fatalf("%s executable = %q", test.channel, got)
		}
		if got := test.channel.KeychainService("link.whitekiwi.c6s.cli.session"); got != test.service {
			t.Fatalf("%s service = %q", test.channel, got)
		}
		if got := test.channel.DefaultServer(); got != test.server {
			t.Fatalf("%s server = %q", test.channel, got)
		}
	}
}

func TestParseRejectsUnknownChannel(t *testing.T) {
	if _, err := Parse("nightly"); err == nil {
		t.Fatal("Parse(nightly) succeeded")
	}
}
