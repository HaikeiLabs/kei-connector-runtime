### Fixed: allow spawned process spans in the default session

Pi can use the owner-only process-span routes without a named runtime session.
The runtime still binds each short-lived handle to the exact session value,
validates the active parent, and consumes the handle once.
