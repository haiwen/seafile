bin_SCRIPTS = seaf-cli

EXTRA_DIST = seaf-cli

install-exec-hook:
	sed -e 's|^SEAF_CLI_VERSION = ""$$|SEAF_CLI_VERSION = "$(PACKAGE_VERSION)"|' \
		"$(DESTDIR)$(bindir)/seaf-cli" > "$(DESTDIR)$(bindir)/seaf-cli.tmp" && \
	mv "$(DESTDIR)$(bindir)/seaf-cli.tmp" "$(DESTDIR)$(bindir)/seaf-cli" && \
	chmod 0755 "$(DESTDIR)$(bindir)/seaf-cli"
