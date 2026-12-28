### Fixed: records after a restart keep their session

After a restart of `kei-proxy serve`, audit records could be sent without their
session while the control plane refused identity requests and heartbeats, for
example with 429. The identity read from the stored policy bundle had cleared
the contract features the control plane had already named. Only an answer of the
control plane changes them now, also when a bundle moves to another workspace.
