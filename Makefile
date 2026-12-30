BINARY     := k-mosaic-cli
TUI_BINARY := k-mosaic-tui
PKG        := ./...

.PHONY: all build build-tui test test-race test-386 test-tui test-timing objdump fuzz fuzz-tui bench bench-tui vet fmt cross-build cross-build-tui check-site check-fsutil clean

all: vet test build

build:
	GOWORK=off go build -o $(BINARY) ./cmd/k-mosaic-cli

build-tui:
	@ROOT="$$(pwd)"; WD="$$(mktemp -d)"; WF="$$WD/go.work"; trap 'rm -rf "$$WD"' EXIT; \
	printf 'go 1.24.0\n\nuse "%s/tui"\n\nreplace github.com/BackendStack21/k-mosaic-go/v3 => "%s"\n' "$$ROOT" "$$ROOT" > "$$WF"; \
	GOWORK="$$WF" go build -C tui -o "$$ROOT/$(TUI_BINARY)" ./cmd/k-mosaic-tui

test:
	GOWORK=off go test -count=1 $(PKG)

test-race:
	GOWORK=off go test -race -count=1 $(PKG)

test-386:
	GOWORK=off GOARCH=386 go vet $(PKG)
	GOWORK=off GOARCH=386 go test -count=1 $(PKG)

test-tui: check-fsutil
	@ROOT="$$(pwd)"; WD="$$(mktemp -d)"; WF="$$WD/go.work"; trap 'rm -rf "$$WD"' EXIT; \
	printf 'go 1.24.0\n\nuse "%s/tui"\n\nreplace github.com/BackendStack21/k-mosaic-go/v3 => "%s"\n' "$$ROOT" "$$ROOT" > "$$WF"; \
	GOWORK="$$WF" go vet -C tui ./... && \
	GOWORK="$$WF" go test -C tui -race -count=1 ./... && \
	GOWORK="$$WF" GOARCH=386 go test -C tui -count=1 ./...

objdump:
	GOWORK=off GOAMD64=v1 go test -v -count=1 -run '^(TestParseFuncDisasm|TestObjdumpConstantTimeKernels)$$' ./kem/
	GOWORK=off GOAMD64=v3 go test -v -count=1 -run '^(TestParseFuncDisasm|TestObjdumpConstantTimeKernels)$$' ./kem/

test-timing:
	GOWORK=off KMOSAIC_TIMING_TESTS=1 go test -v -p 1 -count=1 -run '^TestDudect' ./kem/ ./internal/hqc/ ./internal/frodokem/ ./internal/mldsa/

fuzz:
	GOWORK=off go test -run=^$$ -fuzz=FuzzDSKEMDecapsAndEnvelopeOpen -fuzztime=5s ./combiner/
	GOWORK=off go test -run=^$$ -fuzz=FuzzTESIGVerify -fuzztime=5s ./combiner/
	GOWORK=off go test -run=^$$ -fuzz=FuzzWireContract -fuzztime=5s ./wire/
	GOWORK=off go test -run=^$$ -fuzz=FuzzSuitePolicyContract -fuzztime=5s ./suite/
	GOWORK=off go test -run=^$$ -fuzz=FuzzKEMRealDecapsAndOpen -fuzztime=5s ./kem/
	GOWORK=off go test -run=^$$ -fuzz=FuzzKEMContractInvariants -fuzztime=5s ./kem/
	GOWORK=off go test -run=^$$ -fuzz=FuzzSIGRealVerifyAndParse -fuzztime=5s ./sign/
	GOWORK=off go test -run=^$$ -fuzz=FuzzSIGContractInvariants -fuzztime=5s ./sign/
	GOWORK=off go test -run=^$$ -fuzz=FuzzCLIContract -fuzztime=5s ./cmd/k-mosaic-cli/

fuzz-tui:
	@ROOT="$$(pwd)"; WD="$$(mktemp -d)"; WF="$$WD/go.work"; trap 'rm -rf "$$WD"' EXIT; \
	printf 'go 1.24.0\n\nuse "%s/tui"\n\nreplace github.com/BackendStack21/k-mosaic-go/v3 => "%s"\n' "$$ROOT" "$$ROOT" > "$$WF"; \
	for ft in FuzzTUISanitizeDisplay FuzzTUIFSInspector FuzzTUIInputValidation FuzzTUIStateMachine FuzzTUIHeadlessRender; do \
		GOWORK="$$WF" go test -C tui -run=^$$ -fuzz="^$${ft}$$" -fuzztime=5s ./internal/app || exit 1; \
	done

bench:
	GOWORK=off go test -run=^$$ -bench=. -benchmem -benchtime=500ms -cpu=1,4 ./kem/ ./sign/

bench-tui:
	@ROOT="$$(pwd)"; WD="$$(mktemp -d)"; WF="$$WD/go.work"; trap 'rm -rf "$$WD"' EXIT; \
	printf 'go 1.24.0\n\nuse "%s/tui"\n\nreplace github.com/BackendStack21/k-mosaic-go/v3 => "%s"\n' "$$ROOT" "$$ROOT" > "$$WF"; \
	GOWORK="$$WF" go test -C tui -run=^$$ -bench=. -benchmem -benchtime=1s ./internal/app

vet:
	GOWORK=off go vet $(PKG)

fmt:
	gofmt -s -w .

check-fsutil:
	diff -ru internal/fsutil tui/internal/fsutil

check-site:
	sh -n site/install.sh
	bash -n site/install.sh
	sh site/install.sh --dry-run
	sh site/install.sh --tui --dry-run
	node --check site/app.js
	node -e 'const fs=require("fs"); const cfg=JSON.parse(fs.readFileSync("wrangler.jsonc","utf8").replace(/^\s*\/\/.*$$/gm,"")); if(cfg.assets?.directory!=="./site") throw new Error("wrangler.jsonc must publish ./site"); for(const f of ["site/_headers","site/llms.txt","site/llms-full.txt","site/og.png","site/favicon.svg","site/favicon.ico","site/favicon-64.png","site/apple-touch-icon.png","site/icon-512.png","site/site.webmanifest"]){ if(!fs.existsSync(f)) throw new Error("missing "+f); } JSON.parse(fs.readFileSync("site/site.webmanifest","utf8")); const html=fs.readFileSync("site/index.html","utf8"); const m=html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/); if(!m) throw new Error("missing JSON-LD"); JSON.parse(m[1]); if(fs.existsSync("site/CNAME")) throw new Error("unexpected GitHub Pages site/CNAME");'

cross-build:
	@for entry in \
		linux/amd64/ linux/arm64/ linux/386/ linux/arm/7 linux/riscv64/ linux/ppc64le/ linux/s390x/ \
		darwin/amd64/ darwin/arm64/ \
		freebsd/amd64/ freebsd/arm64/ \
		windows/amd64/ windows/arm64/ windows/386/; do \
		goos=$${entry%%/*}; rest=$${entry#*/}; goarch=$${rest%%/*}; goarm=$${rest#*/}; \
		GOWORK=off CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch GOARM=$$goarm go build $(PKG) || exit 1; \
		echo "OK: $$goos/$$goarch$${goarm:+ (GOARM=$$goarm)}"; \
	done

cross-build-tui:
	@ROOT="$$(pwd)"; WD="$$(mktemp -d)"; WF="$$WD/go.work"; trap 'rm -rf "$$WD"' EXIT; \
	printf 'go 1.24.0\n\nuse "%s/tui"\n\nreplace github.com/BackendStack21/k-mosaic-go/v3 => "%s"\n' "$$ROOT" "$$ROOT" > "$$WF"; \
	for entry in \
		linux/amd64/ linux/arm64/ linux/386/ linux/arm/7 linux/riscv64/ linux/ppc64le/ linux/s390x/ \
		darwin/amd64/ darwin/arm64/; do \
		goos=$${entry%%/*}; rest=$${entry#*/}; goarch=$${rest%%/*}; goarm=$${rest#*/}; \
		GOWORK="$$WF" CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch GOARM=$$goarm go build -C tui ./... || exit 1; \
		echo "OK TUI: $$goos/$$goarch$${goarm:+ (GOARM=$$goarm)}"; \
	done

clean:
	rm -f $(BINARY) $(TUI_BINARY)
