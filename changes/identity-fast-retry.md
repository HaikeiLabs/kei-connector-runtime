### Fixed: calls work again seconds after a start without the control plane

When `kei-proxy serve` started while the control plane did not answer, it
denied tool calls with `agent_not_assigned` and asked again only at the next
poll, about a minute later. It now asks again after 2, 4, 8, 16 and 32 seconds,
and then at the normal interval. Until the first answer, calls are still denied.
