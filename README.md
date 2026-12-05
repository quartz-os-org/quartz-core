# quartz-core

quartz-core implements the desktop-facing system services exposed through
[libquartz](https://github.com/quartz-os-org/libquartz). It owns login,
seats, session lifecycle, and power policy. It can delegate account
lookup, device discovery, and networking to existing providers.

[garnet](https://github.com/quartz-os-org/garnet) is the other program in
the init design. It boots the system and supervises system and per-user
processes. quartz-core owns the boot-scoped registry for authenticated login sessions,
including allocation, UID binding, and runtime directories. Its private
state under /run survives a core restart. It starts and stops supervised
process scopes through garnet's
private interface. [corundum](https://github.com/quartz-os-org/quartz-security)
owns permission decisions.

The first implementation will use garnet directly. An archived native
client will run across successive garnet-based releases to verify the
documented service behavior. The first VM prototype bridges libquartz to
garnet for one test service and checks peer UID. Session and seat providers
and corundum-based authorization are planned.

## Service logs

Quartz-core receives service logs over a private socket inherited from
garnet and mirrors them to the serial console in the test image. The
root-owned log store defaults to `/run/quartz/logs`. Set
`QUARTZ_LOG_DIRECTORY` to a directory on a mounted persistent volume
to retain the current and previous boots. Core uses the kernel boot ID
to distinguish a reboot from a restart of the log reader. Each boot can
store up to 1 MiB. Core reports when it stops storing records and keeps
reading the serial stream.

Administrators can use `quartz-logs` or `quartz-logs --previous` while core
is running. From the Scheme shell, use `(run "quartz-logs" "--previous")`.
The CLI uses `quartz_log_open_boot` from libquartz. Core checks the caller's
kernel UID and returns a read-only descriptor only to root. In recovery,
`quartz-core --logs [--previous]` reads the private store directly using
the same configured log directory. The GNOME Logs adapter still needs a
desktop authorization path for users who are signed in without root.

## Account and session requests

Settings and Parental Controls obtain the calling account ID through
libquartz for display and account selection. The current ID is a
process credential. It carries no permission to read or modify another
account.

The remaining desktop integration needs base requests for session
enumeration and change notifications, and privileged account and
parental policy operations. For these operations quartz-core must derive
the caller from the connection's kernel credentials and resolve their
session on the base side. Corundum decides whether that caller may
perform the named operation on the target account. The destination
service checks that decision when it applies the operation.

The prototype implements the policy query through
`quartz_policy_check`. The two supported actions cover account and
parental controls administration. quartz-core evaluates them with
corundum using the peer UID. The session provider, desktop grants, and
privileged writes through this interface are pending. The preview
continues enforcing its existing account and parental policy.

[quartz project index](https://github.com/quartz-os-org/quartz)

## Contributing

Read the [contribution guidelines](CONTRIBUTING.md) before proposing a change.

## License

Original quartz code and documentation in this repository are available under the [MIT License](LICENSE). Third-party material and upstream-derived patches remain subject to their applicable licenses and notices.
