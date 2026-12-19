"""Transport boundary for the desktop shell; no transport is loaded here.

All methods must return promptly and may raise on immediate failure. Backend
callbacks may originate on any thread. Callbacks must only be invoked after
subscribe(); the UI marshals them to GTK's main thread. The backend owns all
networking and MUST remain invisible until set_visible(True) is requested.

browse() emits Devices; set_visible() emits Visibility only after the requested
state is effective. VisibilityFailed reports a known state, or None when the
state is unconfirmed. send() returns immediately; emit
Transfer events for progress and terminal results. Never report success until
transport confirms it. cancel() requests cancellation, not a success result.
An explicit GTK send_selected click authorizes only that outgoing operation;
show the code inline and wait for peer acceptance. For every incoming offer
and manual programmatic send() PIN comparison, emit Offer with a
one-shot decide(bool) callback and a unique nonempty offer_id. OfferRevoked
invalidates timed-out or cancelled offers, including out-of-order delivery.
The backend must not transfer before acceptance;
rejection/closure must abort. Names, text and messages are untrusted plain text.
PINs must be 1–32 ASCII digits; invalid PINs are rejected by the shell. close()
must stop discovery, visibility and transfers, and reject any outstanding offers,
including offers still queued for UI dispatch. Timed visibility must expire safely; persistence requires explicit opt-in.
"""
from dataclasses import dataclass, field
from typing import Callable, Protocol, Union


class BackendUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Device:
    id: str
    name: str


@dataclass(frozen=True)
class Devices:
    items: tuple[Device, ...]


@dataclass(frozen=True)
class Visibility:
    visible: bool


@dataclass(frozen=True)
class VisibilityFailed:
    visible: bool | None  # None means the state is not confirmed
    message: str


FINISHED_DISCONNECTED = 'Transmission finished; device disconnected before receipt could be verified.'
FINISHED_NO_ACK = 'Transmission finished; receipt unverified (no valid acknowledgement).'


@dataclass(frozen=True)
class Transfer:
    id: str
    peer: str
    status: str  # pending, active, complete, failed, cancelled
    progress: float = 0.0  # 0..1; backend reports actual progress
    detail: str = ''
    incoming: bool = False
    saved: tuple = field(default=(), repr=False)  # private local paths, never diagnostic text

    @property
    def delivery_unverified(self):
        # Preserve the fail-closed backend contract; only these two terminal
        # outcomes establish that all final writes actually returned.
        return self.status == 'failed' and self.detail in (FINISHED_DISCONNECTED, FINISHED_NO_ACK)


@dataclass(frozen=True)
class Offer:
    peer: str
    summary: str
    pin: str
    incoming: bool
    decide: Callable[[bool], None]
    offer_id: str = ''


@dataclass(frozen=True)
class OfferRevoked:
    offer_id: str


@dataclass(frozen=True)
class Error:
    message: str


Event = Union[Devices, Visibility, VisibilityFailed, Transfer, Offer, OfferRevoked, Error]


class Backend(Protocol):
    def subscribe(self, on_event: Callable[[Event], None]) -> None: ...
    def browse(self) -> None: ...
    def send(self, device_id: str, files: tuple[str, ...], text: str) -> None: ...
    def set_visible(self, visible: bool) -> None: ...
    def cancel(self, transfer_id: str) -> None: ...
    def close(self) -> None: ...


class UnavailableBackend:
    """Default: no transport, no discovery, no implicit simulated success."""
    def subscribe(self, on_event):
        self.on_event = on_event

    def _unavailable(self, *args):
        raise BackendUnavailable('No sharing backend is connected.')

    browse = send = set_visible = cancel = _unavailable

    def close(self):
        pass
