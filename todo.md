# Open work

The Go daemon in `connect-daemon` replaced the Rust daemon. The production
review of the Rust code that this file used to track no longer applies; that
code is gone. What remains open:

- [ ] **Windows.** Connect does not support Windows yet. The plugin refuses
  every command that needs the daemon there. Windows needs a daemon, a
  network helper and a service model before the plugin can offer an install.
- [ ] **Validation on real hosts.** The plugin's helper setup on Linux and
  macOS, the upgrade of an installed Rust daemon service, and site routing
  against a real gateway and LAN have not yet run on a real host. See
  [What is not supported](connect-daemon/README.md#what-is-not-supported).
- [ ] **Site routing and host split DNS on macOS.**
- [ ] **Reacting to host network changes.** A tunnel on a dead path is found
  only by its own timeouts.
- [ ] **Re-reading the Connector on restart.** A restarted daemon reattaches
  from saved state; only `up` re-reads the Connector.
- [ ] **A system service.** The daemon runs as a user, even with a
  credentials file. A system service an earlier release installed is not
  upgraded; the plugin's `daemon` commands take `--system` to stop and
  remove it.
- [ ] **Services, dials and peer networks.** The Go daemon does not share or
  dial services or connect peer networks. Its API answers those routes with
  `not_supported`.
