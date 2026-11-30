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

The first service adapter will let the reference VM switch supervisors
while an unchanged native client continues to see the same documented
behavior. Implementation is pending.

[quartz project index](https://github.com/quartz-os-org/quartz)
