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

[quartz project index](https://github.com/quartz-os-org/quartz)
