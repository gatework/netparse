include standard.mk

CHECK_EXTRA := modverify
FUZZTIME ?= 20s

.PHONY: modverify fuzz
modverify:
	$(GO) mod verify

fuzz:
	$(GO) test -run '^$$' -fuzz '^FuzzWLAN$$' -fuzztime $(FUZZTIME) ./comware
	$(GO) test -run '^$$' -fuzz '^FuzzPortChannels$$' -fuzztime $(FUZZTIME) ./nxos
