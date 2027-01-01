.PHONY: build check fuzz-smoke test test-race test-release test-release-source

build:
	go build -trimpath -o bin/c6s ./cmd/c6s

test:
	go test -p 1 -parallel 1 ./...

test-race:
	go test -race -p 1 -parallel 1 ./...

test-release:
	scripts/test-release-package.sh

test-release-source:
	sh scripts/test-release-source.sh

check:
	test -z "$$(gofmt -l .)"
	go test -p 1 -parallel 1 ./...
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
