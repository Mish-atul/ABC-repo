COMMANDS := setup migrate seed build dev lint format test test-lab e2e quality secrets lab-up lab-down lab-reset backup reset-local
.PHONY: $(COMMANDS)
$(COMMANDS):
	@python3 scripts/kav.py $@
