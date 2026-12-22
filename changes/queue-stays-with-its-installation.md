### Fixed: queued audit records stay with their installation

When a state directory got the credential of another installation, audit
records still queued by the old one were sent under the new one. The old queue
is now moved to `<queue>.set-aside/`, kept, and never sent; one warning says
where it is and how many records it holds. Nothing is sent before the control
plane has confirmed the installation. A new key for the same installation
changes nothing.
