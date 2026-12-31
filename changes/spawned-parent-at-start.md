### Fixed: queued records of a spawned harness keep their parent when serve starts

When records of a harness that another agent run had started were already in
the audit queue as `kei-proxy serve` started, serve could send them before its
policy refresher knew the installation. They were then filed under a trace
session of their own instead of their parent's. Serve now takes the
installation from the same control plane answer that lets it send the queue, so
these records join their parent. A parent on another installation is still not
joined.
