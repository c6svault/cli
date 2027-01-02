# One test at a time, for a computer that does other work too. CI runs the packages side by side.
TEST_FLAGS ?= -p 1 -parallel 1
# These tests stop real processes within a fraction of a second, so nothing else runs beside them.
TIMED = ./internal/command
LIST = all=$$(go list ./...)
OTHERS = $$(echo "$$all" | grep -vx 'github.com/c6svault/cli/internal/command')

.PHONY: build check fuzz-smoke test test-race test-release test-release-source

build:
	go build -trimpath -o bin/c6s ./cmd/c6s

test:
	$(LIST) && go test $(TEST_FLAGS) $(OTHERS)
	go test $(TEST_FLAGS) $(TIMED)

test-race:
	$(LIST) && go test -race $(TEST_FLAGS) $(OTHERS)
	go test -race $(TEST_FLAGS) $(TIMED)

test-release:
	scripts/test-release-package.sh

test-release-source:
	sh scripts/test-release-source.sh

check:
	test -z "$$(gofmt -l .)"
	$(LIST) && go test $(TEST_FLAGS) $(OTHERS)
	go test $(TEST_FLAGS) $(TIMED)
	go vet ./...
	go build -trimpath -o /dev/null ./cmd/c6s

fuzz-smoke:
	go test -p 1 -parallel 1 ./internal/remote -run=^$$ -fuzz=FuzzActionRetryAfter -fuzztime=3s
	go test -p 1 -parallel 1 ./internal/totp -run=^$$ -fuzz=FuzzParseURI -fuzztime=3s
	go test -p 1 -parallel 1 ./internal/actionintent -run=^$$ -fuzz=FuzzOpenForChannel -fuzztime=3s
	go test -p 1 -parallel 1 ./internal/protocol -run=^$$ -fuzz=FuzzDecodeApprovalFixture -fuzztime=3s

.PHONY: security-campaign
security-campaign:
	python3 scripts/security-campaign.py --output "$${C6S_CAMPAIGN_REPORT:?set C6S_CAMPAIGN_REPORT to a new file outside the checkout}"
