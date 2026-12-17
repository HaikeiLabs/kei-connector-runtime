### Added: local opt-out for first-party diagnostics

First-party eligibility now comes from the daemon's cached control-plane policy. Set `KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED=true` to unconditionally disable first-party diagnostics for a runtime process, even when admin settings enable it.
