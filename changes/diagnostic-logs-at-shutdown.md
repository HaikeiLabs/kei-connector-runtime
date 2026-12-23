### Fixed: optional diagnostic logs are no longer lost at shutdown

If kei-proxy stopped while it was sending diagnostic logs to your own OTLP
collector, or waiting to send them again, those logs were lost. The export under
way now finishes within the same shutdown limit as before. Audit records were
never affected.
