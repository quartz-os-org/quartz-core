# quartz-core

quartz-core implements the desktop-facing system services exposed through
[libquartz](https://github.com/quartz-os-org/libquartz). It owns login,
seats, session lifecycle, and power policy. It can delegate account
lookup, device discovery, and networking to existing providers.

[garnet](https://github.com/quartz-os-org/garnet) is the other program in
the init design. It boots the system and supervises system and per-user
processes. quartz-core starts and stops session services through garnet's
private interface. [corundum](https://github.com/quartz-os-org/quartz-security)
owns permission decisions.

The first implementation will use garnet directly. An archived native
client will run across successive garnet-based releases to verify the
documented service behavior. The first VM prototype bridges libquartz to
garnet for one test service and checks peer UID. Session and seat providers
and corundum-based authorization are planned.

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
