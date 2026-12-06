# Native integration provenance

The maintained C libseat transport and upstream seatd code retain their MIT
license in `LICENSE`. Native seat-contextd integration additions are
GPL-3.0-only; see `LICENSES/GPL-3.0-only.txt`. Upstream notices are not replaced.

The integration extends this maintained history from
https://github.com/shaitan-machine1/libseat at
`42fe3abfdcaefd2d5cbd21f9db803b9da6a2ca6c`, reusing its seatd application
transport rather than replacing libseat with Rust. The context SDK dependency
is the installed public `lib-seat-context` interface.

The `libseat-seat-contextd` Meson option is explicitly selected. Native-only
builds disable seatd, Multiseatd, logind and builtin backends; failed native
bootstrap is not permission to fall through to device opens or another owner.
The retained authority descriptor and `SEAT_CONTEXTD_AUTHORITY_FD` marker remain
available to other trusted SDKs in the process, with CLOEXEC set. They must not
be passed to ordinary application children. Broker connections are independent
CLOEXEC descriptors. `libseat_switch_session()` on this backend uses the
existing seatd switch request. Seat-deviced authorizes it only for a live,
enabled connection on the VT-bound seat. A successful reply means the kernel
accepted the request, not that the target VT is already active.

The disposable context fixture covers actual private-bus acquisition and retained
authority; root credentials are restricted to an explicitly isolated user/network
namespace. This is not physical DRM/input/VT revocation acceptance.
