BINARY := k-mosaic-cli
PKG    := ./...

.PHONY: all build test test-race test-386 test-timing objdump fuzz bench vet fmt cross-build check-site clean

all: vet test build

build:
	go build -o $(BINARY) ./cmd/k-mosaic-cli

test:
	go test -count=1 $(PKG)

test-race:
	go test -race -count=1 $(PKG)

test-386:
	GOARCH=386 go vet $(PKG)
	GOARCH=386 go test -count=1 $(PKG)

objdump:
	GOAMD64=v1 go test -v -count=1 -run '^(TestParseFuncDisasm|TestObjdumpConstantTimeKernels)$$' ./kem/
	GOAMD64=v3 go test -v -count=1 -run '^(TestParseFuncDisasm|TestObjdumpConstantTimeKernels)$$' ./kem/

test-timing:
	KMOSAIC_TIMING_TESTS=1 go test -v -p 1 -count=1 -run '^TestDudect' ./kem/ ./internal/hqc/ ./internal/frodokem/ ./internal/mldsa/

fuzz:
	go test -run=^$$ -fuzz=FuzzDSKEMDecapsAndEnvelopeOpen -fuzztime=5s ./combiner/
	go test -run=^$$ -fuzz=FuzzTESIGVerify -fuzztime=5s ./combiner/
	go test -run=^$$ -fuzz=FuzzWireContract -fuzztime=5s ./wire/
	go test -run=^$$ -fuzz=FuzzSuitePolicyContract -fuzztime=5s ./suite/
	go test -run=^$$ -fuzz=FuzzKEMRealDecapsAndOpen -fuzztime=5s ./kem/
	go test -run=^$$ -fuzz=FuzzKEMContractInvariants -fuzztime=5s ./kem/
	go test -run=^$$ -fuzz=FuzzSIGRealVerifyAndParse -fuzztime=5s ./sign/
	go test -run=^$$ -fuzz=FuzzSIGContractInvariants -fuzztime=5s ./sign/
	go test -run=^$$ -fuzz=FuzzCLIContract -fuzztime=5s ./cmd/k-mosaic-cli/

bench:
	go test -run=^$$ -bench=. -benchmem -benchtime=500ms -cpu=1,4 ./kem/ ./sign/

vet:
	go vet $(PKG)

fmt:
	gofmt -s -w .

check-site:
	sh -n site/install.sh
	sh site/install.sh --dry-run
	node --check site/app.js

cross-build:
	@for entry in \
		linux/amd64/ linux/arm64/ linux/386/ linux/arm/7 linux/riscv64/ linux/ppc64le/ linux/s390x/ \
		darwin/amd64/ darwin/arm64/ \
		freebsd/amd64/ freebsd/arm64/ \
		windows/amd64/ windows/arm64/ windows/386/; do \
		goos=$${entry%%/*}; rest=$${entry#*/}; goarch=$${rest%%/*}; goarm=$${rest#*/}; \
		CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch GOARM=$$goarm go build $(PKG) || exit 1; \
		echo "OK: $$goos/$$goarch$${goarm:+ (GOARM=$$goarm)}"; \
	done

clean:
	rm -f $(BINARY)
