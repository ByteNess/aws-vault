VERSION=$(shell git describe --tags --candidates=1 --dirty)
BUILD_FLAGS=-ldflags="-s -w -X main.Version=$(VERSION)" -trimpath
CERT_ID ?= Developer ID Application: ByteNess (R)
INSTALL_DIR ?= ~/bin
GOTEST_FLAGS ?= -race
.PHONY: binaries clean release install snapshot run check-fmt docs-serve docs-serve-docker docs-build test-zsh-completion
# Go's build cache skips unchanged work, so always invoke go build
.PHONY: aws-vault aws-vault-darwin-amd64 aws-vault-darwin-arm64 aws-vault-freebsd-amd64 aws-vault-linux-amd64 aws-vault-linux-arm64 aws-vault-linux-ppc64le aws-vault-linux-arm7 aws-vault-windows-386.exe aws-vault-windows-amd64.exe aws-vault-windows-arm64.exe

ifeq ($(shell uname), Darwin)
aws-vault: | check-fmt
	go build -ldflags="-s -w -X main.Version=$(VERSION)" -o $@ .
	codesign --options runtime --timestamp --sign "$(CERT_ID)" $@

build: aws-vault
else
aws-vault: | check-fmt
	go build -ldflags="-s -w -X main.Version=$(VERSION)" -o $@ .

build: aws-vault
endif

check-fmt: ## Fail if any Go files need gofmt
	@out=$$(gofmt -l .); \
	if [ -n "$$out" ]; then \
		echo "The following files are not gofmt'd:"; \
		echo "$$out"; \
		echo; \
		echo "Run 'make fmt' to fix."; \
		exit 1; \
	fi

install: aws-vault
	mkdir -p $(INSTALL_DIR)
	rm -f $(INSTALL_DIR)/aws-vault
	cp -a ./aws-vault $(INSTALL_DIR)/aws-vault

binaries: aws-vault-linux-amd64 aws-vault-linux-arm64 aws-vault-linux-ppc64le aws-vault-linux-arm7 aws-vault-darwin-amd64 aws-vault-darwin-arm64 aws-vault-windows-386.exe aws-vault-windows-arm64.exe aws-vault-freebsd-amd64
dmgs: aws-vault-darwin-amd64.dmg aws-vault-darwin-arm64.dmg

clean:
	rm -rf ./aws-vault ./aws-vault-*-* ./SHA256SUMS dist/

snapshot: clean ## Build local snapshot
	goreleaser build --clean --snapshot --single-target

run:
	go run .

test: ## Run tests
	go test $(GOTEST_FLAGS) ./...

test-zsh-completion: ## Check the zsh completion script in a real zsh (needs zsh)
	@tmp=$$(mktemp -d); \
	go build -o $$tmp/aws-vault . && zsh -f contrib/completions/zsh/test/run.zsh $$tmp/aws-vault; \
	status=$$?; rm -rf $$tmp; exit $$status

fmt: **/*.go ## Formt Golang code
	go fmt ./...

lint:
	golint ./...

vet:
	go vet -all ./...

docs-serve: ## Serve the documentation site locally on http://localhost:1313/
	cd docs && hugo server --disableFastRender

docs-serve-docker: ## Serve the documentation site with the Hugo version pinned in docs/Dockerfile
	docker build -t aws-vault-docs - < docs/Dockerfile
	docker run --rm -p 1313:1313 -v "$(CURDIR)":/project aws-vault-docs server --source docs --bind 0.0.0.0 --disableFastRender

docs-build: ## Build the documentation site into docs/public/
	cd docs && hugo --gc --minify

release: binaries SHA256SUMS

	@echo "\nTo create a new release run:\n\n    gh release create --title $(VERSION) $(VERSION) \
	aws-vault-darwin-amd64.dmg \
	aws-vault-darwin-arm64.dmg \
	aws-vault-freebsd-amd64 \
	aws-vault-linux-amd64 \
	aws-vault-linux-arm64 \
	aws-vault-linux-arm7 \
	aws-vault-linux-ppc64le \
	aws-vault-windows-386.exe \
	aws-vault-windows-arm64.exe \
	SHA256SUMS\n"

	@echo "\nTo update homebrew-cask run:\n\n    brew bump-cask-pr --version $(shell echo $(VERSION) | sed 's/v\(.*\)/\1/') aws-vault\n"

ubuntu-latest: aws-vault-linux-amd64 aws-vault-linux-arm64 aws-vault-linux-ppc64le aws-vault-windows-amd64.exe aws-vault-windows-arm64.exe aws-vault-freebsd-amd64

macos-latest: aws-vault-darwin-amd64 aws-vault-darwin-arm64

aws-vault-darwin-amd64:
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=1 SDKROOT=$(shell xcrun --sdk macosx --show-sdk-path) go build $(BUILD_FLAGS) -o $@ .
ifdef CERT_ID
	codesign --options runtime --timestamp --sign "$(CERT_ID)" $@
endif

aws-vault-darwin-arm64:
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 SDKROOT=$(shell xcrun --sdk macosx --show-sdk-path) go build $(BUILD_FLAGS) -o $@ .
ifdef CERT_ID
	codesign --options runtime --timestamp --sign "$(CERT_ID)" $@
endif

aws-vault-freebsd-amd64:
	GOOS=freebsd GOARCH=amd64 go build $(BUILD_FLAGS) -o $@ .

aws-vault-linux-amd64:
	GOOS=linux GOARCH=amd64 go build $(BUILD_FLAGS) -o $@ .

aws-vault-linux-arm64:
	GOOS=linux GOARCH=arm64 go build $(BUILD_FLAGS) -o $@ .

aws-vault-linux-ppc64le:
	GOOS=linux GOARCH=ppc64le go build $(BUILD_FLAGS) -o $@ .

aws-vault-linux-arm7:
	GOOS=linux GOARCH=arm GOARM=7 go build $(BUILD_FLAGS) -o $@ .

aws-vault-windows-386.exe:
	GOOS=windows GOARCH=386 go build $(BUILD_FLAGS) -o $@ .

aws-vault-windows-amd64.exe:
	GOOS=windows GOARCH=amd64 go build $(BUILD_FLAGS) -o $@ .

aws-vault-windows-arm64.exe:
	GOOS=windows GOARCH=arm64 go build $(BUILD_FLAGS) -o $@ .

aws-vault-darwin-amd64.dmg: aws-vault-darwin-amd64
	./bin/create-dmg aws-vault-darwin-amd64 $@

aws-vault-darwin-arm64.dmg: aws-vault-darwin-arm64
	./bin/create-dmg aws-vault-darwin-arm64 $@

aws-vault_sha256_checksums.txt:
	sha256sum \
	  aws-vault-* \
	    > $@

SHA256SUMS: binaries dmgs
	shasum -a 256 \
	  aws-vault-darwin-amd64.dmg \
	  aws-vault-darwin-arm64.dmg \
	  aws-vault-freebsd-amd64 \
	  aws-vault-linux-amd64 \
	  aws-vault-linux-arm64 \
	  aws-vault-linux-arm7 \
	  aws-vault-linux-ppc64le \
	  aws-vault-windows-386.exe \
	  aws-vault-windows-arm64.exe \
	    > $@
