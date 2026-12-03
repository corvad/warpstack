PROTOS := $(wildcard proto/warpstack/v1/*.proto)
CLUSTER := deploy/as401144
PROVIDER ?= vultr
TLS := $(wildcard $(CLUSTER)/tls)

.PHONY: all
all: check build

.PHONY: fmt
fmt:
	gofmt -w .

.PHONY: vet
vet:
	go vet ./...

.PHONY: test
test:
	go test ./...

.PHONY: check
check: vet test
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

.PHONY: proto-deps
proto-deps:
	go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.11

.PHONY: proto
proto: proto-deps
	PATH="$$(go env GOPATH)/bin:$$PATH" protoc -I=. \
	  --go_out=. --go_opt=paths=source_relative \
	  $(PROTOS)

.PHONY: build
build:
	go build -ldflags "-X main.buildVersion=$$(git rev-parse --short=6 HEAD)" -o bin/corticald ./cmd/corticald

.PHONY: linux
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.buildVersion=$$(git rev-parse --short=6 HEAD) -X main.daemonPrints=$$(go run ./cmd/corticald release fingerprints)" -o bin/corticald-linux-amd64 ./cmd/corticald

.PHONY: deploy
deploy: linux
	@test -n "$(IP)" || (echo "usage: make deploy IP=1.2.3.4 [PROVIDER=vultr]" && exit 1)
	@test -f secrets.local || (echo "secrets.local is missing" && exit 1)
	ssh -o StrictHostKeyChecking=accept-new root@$(IP) 'mkdir -p /root/warpstack/zones && rm -f /root/warpstack/zones/*.zone && rm -rf /root/warpstack/www /root/warpstack/tls'
	scp bin/corticald-linux-amd64 root@$(IP):/root/warpstack/corticald
	scp $(CLUSTER)/cluster.txtpb root@$(IP):/root/warpstack/
	scp $(CLUSTER)/zones/*.zone root@$(IP):/root/warpstack/zones/
	scp -r $(CLUSTER)/www root@$(IP):/root/warpstack/
	$(if $(TLS),scp -r $(CLUSTER)/tls root@$(IP):/root/warpstack/)
	ssh root@$(IP) 'chmod +x /root/warpstack/corticald && /root/warpstack/corticald join --config /root/warpstack/cluster.txtpb --provider $(PROVIDER) --zones /root/warpstack/zones --www /root/warpstack/www $(if $(TLS),--tls /root/warpstack/tls) && rm -rf /root/warpstack/tls' < secrets.local

.PHONY: clean
clean:
	rm -rf bin

.PHONY: rollout
rollout: linux
	CLUSTER=$(CLUSTER) sh scripts/rollout.sh

.PHONY: cert
cert:
	@test -n "$(HOST)" || (echo "usage: make cert HOST=example.org" && exit 1)
	acme.sh --issue --server letsencrypt -d $(HOST) --stateless || [ $$? -eq 2 ]
	mkdir -p $(CLUSTER)/tls/$(HOST)
	acme.sh --install-cert -d $(HOST) --ecc --fullchain-file $(CLUSTER)/tls/$(HOST)/fullchain.pem --key-file $(CLUSTER)/tls/$(HOST)/privkey.pem

.PHONY: release
release: linux
	CLUSTER=$(CLUSTER) sh scripts/release.sh

.PHONY: release-status
release-status:
	@ssh root@$$(awk '!/^#/ && NF {print $$1; exit}' $(CLUSTER)/nodes.local) corticald release status
