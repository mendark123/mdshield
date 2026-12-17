VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
PREFIX  ?= /usr
DESTDIR ?=
GOFLAGS := -trimpath -buildmode=pie -mod=readonly
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test vet install clean tarball e2e selinux selinux-install

all: build

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o mdshield ./cmd/mdshield

test:
	go test ./...

vet:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (echo "run gofmt"; gofmt -l .; exit 1)

install: build
	install -D -m 0755 mdshield $(DESTDIR)$(PREFIX)/sbin/mdshield
	install -d -m 0750 $(DESTDIR)/etc/mdshield/rules.d
	install -d -m 0700 $(DESTDIR)/var/lib/mdshield
	install -m 0600 etc/mdshield.toml $(DESTDIR)/etc/mdshield/mdshield.toml
	install -m 0600 etc/allow.list etc/deny.list etc/ignore.list etc/dyndns.list $(DESTDIR)/etc/mdshield/
	install -m 0644 etc/blocklists.toml $(DESTDIR)/etc/mdshield/
	install -m 0644 etc/rules.d/*.toml $(DESTDIR)/etc/mdshield/rules.d/
	install -D -m 0644 dist/mdshield.service $(DESTDIR)$(PREFIX)/lib/systemd/system/mdshield.service
	install -D -m 0644 dist/mdshield-daemon.service $(DESTDIR)$(PREFIX)/lib/systemd/system/mdshield-daemon.service
	install -D -m 0644 dist/mdshield-web.service $(DESTDIR)$(PREFIX)/lib/systemd/system/mdshield-web.service
	install -D -m 0644 dist/mdshield.sysusers $(DESTDIR)$(PREFIX)/lib/sysusers.d/mdshield.conf
	@if [ -z "$(DESTDIR)" ]; then systemd-sysusers $(PREFIX)/lib/sysusers.d/mdshield.conf 2>/dev/null || true; \
	  chgrp mdshield-web /etc/mdshield /etc/mdshield/mdshield.toml 2>/dev/null && chmod 0640 /etc/mdshield/mdshield.toml || true; fi

tarball:
	git archive --format=tar.gz --prefix=mdshield-$(VERSION)/ -o mdshield-$(VERSION).tar.gz HEAD

clean:
	rm -f mdshield mdshield-*.tar.gz dist/selinux/*.pp
	rm -rf dist/selinux/tmp

e2e: build
	unshare -n test/e2e.sh

# Optional SELinux module (needs selinux-policy-devel). See dist/selinux/.
selinux:
	$(MAKE) -C dist/selinux -f /usr/share/selinux/devel/Makefile mdshield.pp

selinux-install: selinux
	semodule -i dist/selinux/mdshield.pp
	restorecon -R /usr/sbin/mdshield /etc/mdshield /var/lib/mdshield
