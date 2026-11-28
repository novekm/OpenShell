# SPDX-License-Identifier: Apache-2.0
"""Original ordinary-user sandbox resources on the existing public RPCs.

This client is for an explicitly authorized ordinary Workbench resource.
It does not admit a protected Agent BODY, confer authority, or implement a
second runtime/controller. Normal gateway authorization remains mandatory.
"""
from __future__ import annotations

from dataclasses import dataclass
import inspect
import math
import queue
import threading
import time
import uuid

from ._proto import openshell_pb2 as pb
from .sandbox import SandboxError, SandboxClient, _workspace_scope, _sandbox_ref

_ISSUER = object()
_END = object()
_FRAME = 64 * 1024
_MAX_STREAM_BYTES = 64 * 1024 * 1024
_MAX_CALLS = 256
_WIRE_PREFIX = "original-owned-v1:"


def _require(value, message):
    if not value:
        raise SandboxError(message)


def _uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except (ValueError, TypeError, AttributeError):
        return False


def _void(operation):
    value = operation()
    if inspect.iscoroutine(value):
        value.close()
    _require(value is None, "ordinary resource currentness must raise or return None")


class _OriginalCap:
    def __init__(self, deadline, remaining, current):
        _require(type(deadline) is int and deadline > 0
                 and callable(remaining) and callable(current),
                 "original ordinary resource deadline/current owner required")
        self.deadline, self.remaining, self.current = deadline, remaining, current
        self.failure = None
        self._failure_lock = threading.Lock()
        seconds = remaining()
        _require(type(seconds) in (int, float) and math.isfinite(seconds) and seconds > 0,
                 "finite original ordinary resource cap required")
        self.anchor = time.monotonic() + min(seconds, (deadline - time.time_ns() // 1_000_000) / 1000)
        self.check()

    def _latched_failure(self):
        with self._failure_lock:
            return self.failure

    def _latch_failure(self, error):
        with self._failure_lock:
            if self.failure is None:
                self.failure = error
            return self.failure

    def time_left(self):
        failure = self._latched_failure()
        if failure is not None:
            raise failure
        try:
            left = min(self.anchor - time.monotonic(),
                       (self.deadline - time.time_ns() // 1_000_000) / 1000)
            _require(math.isfinite(left) and left > 0, "original ordinary resource deadline expired")
            return left
        except BaseException as error:
            raise self._latch_failure(error)

    def check(self):
        failure = self._latched_failure()
        if failure is not None:
            raise failure
        try:
            # No currentness/remaining callback runs under the failure lock.
            _void(self.current)
            seconds = self.remaining()
            _require(type(seconds) in (int, float) and math.isfinite(seconds) and seconds > 0,
                     "original ordinary resource cap is unavailable")
            return min(seconds, self.time_left())
        except BaseException as error:
            raise self._latch_failure(error)


@dataclass(frozen=True, init=False)
class OwnedCleanupSnapshot:
    """Exact nonsecret source observation; UNKNOWN is never disposal credit."""
    def __init__(self, *, _issuer, owner, wire):
        _require(_issuer is _ISSUER and type(owner) is OwnedSandboxSession,
                 "actual original cleanup observation required")
        object.__setattr__(self, "_owner", owner)
        object.__setattr__(self, "_wire", wire.SerializeToString(deterministic=True))

    @property
    def observation(self):
        return pb.OwnedCleanupObservation.FromString(self._wire)

    @property
    def settled(self):
        value = self.observation
        # These are source-owned platform/resource observations, not host RSS,
        # arbitrary process/kernel or protected Agent settlement attestation.
        return (value.HasField("census_complete") and value.census_complete
                and value.HasField("retained_tasks_settled") and value.retained_tasks_settled
                and value.HasField("gateway_metadata_absent") and value.gateway_metadata_absent
                and bool(value.resources)
                and any(row.kind == "main-container" and row.resource_id == self._owner._allocation
                        for row in value.resources)
                and all(row.state in (pb.OWNED_RESOURCE_STATE_OBSERVED_ABSENT,
                                      pb.OWNED_RESOURCE_STATE_PRESERVED)
                        for row in value.resources))


class OwnedSandboxSession:
    """Retain this handle before create; allocation/cleanup never adopts by name.

    The two caps/current owners are captured before allocation. Cleanup uses
    the original separately selected authenticated normal owner after effect
    expiry; this class cannot renew credentials or manufacture that authority.
    """
    def __init__(self, *, _issuer, client, workspace, name, spec, expected_compute_driver, create_request_id,
                 stop_request_id, delete_request_id, deadline_unix_millis,
                 remaining_seconds, require_current, cleanup_deadline_unix_millis,
                 cleanup_remaining_seconds, require_cleanup_current, observe_call):
        _require(_issuer is _ISSUER and type(client) is SandboxClient
                 and client._ordinary_resource_stub is not None
                 and client._ordinary_resource_channel is client._channel
                 and type(expected_compute_driver) is str and expected_compute_driver
                 and type(workspace) is str and workspace
                 and type(name) is str and name and len(name.encode()) <= 256
                 and all(_uuid(value) for value in
                         (create_request_id, stop_request_id, delete_request_id))
                 and len({create_request_id, stop_request_id, delete_request_id}) == 3
                 and type(spec) is pb.SandboxSpec and callable(observe_call),
                 "actual normal client, original resource intent and operation IDs required")
        _require(type(cleanup_deadline_unix_millis) is int and type(deadline_unix_millis) is int
                 and cleanup_deadline_unix_millis >= deadline_unix_millis,
                 "cleanup cap must be selected before allocation and cover effect cap")
        self.client, self.workspace, self.name = client, workspace, name
        self._expected_compute_driver = expected_compute_driver
        self._channel, self._stub = client._channel, client._ordinary_resource_stub
        self._effect = _OriginalCap(deadline_unix_millis, remaining_seconds, require_current)
        self._cleanup = _OriginalCap(cleanup_deadline_unix_millis,
                                    cleanup_remaining_seconds, require_cleanup_current)
        self._spec = spec.SerializeToString(deterministic=True)
        self.create_request_id, self.stop_request_id, self.delete_request_id = (
            create_request_id, stop_request_id, delete_request_id)
        self._observe_call = observe_call
        self._attempts, self._calls, self._streams = set(), [], []
        self._registry_lock = threading.Lock()
        self._effects_cancelled = threading.Event()
        self._call_slots = 0
        self._cancel_signals = []
        self._effect_calls, self.cleanup_errors = [], []
        self._sandbox_id = self._allocation = self._main = self._owner_session = None
        self.sandbox = None
        self.first_error = None
        self._cleanup_only = False
        self._delete_wire = None

    @classmethod
    def prepare(cls, client, **fields):
        _require(cls is OwnedSandboxSession, "actual ordinary resource owner required")
        return cls(_issuer=_ISSUER, client=client, **fields)

    def _current_transport(self):
        _require(type(self.client) is SandboxClient
                 and self.client._channel is self._channel is self.client._ordinary_resource_channel
                 and self.client._ordinary_resource_stub is self._stub,
                 "original normal authenticated transport changed")

    def _reserve_call(self, *, effect=True):
        with self._registry_lock:
            _require(self._call_slots < _MAX_CALLS,
                     "original ordinary resource Call bound exhausted")
            _require(not effect or not self._effects_cancelled.is_set(),
                     "original effects have been cancelled")
            self._call_slots += 1  # Includes unknown sends; never refunded.

    def _retain_call(self, call, *, effect=True):
        with self._registry_lock:
            self._calls.append(call)  # Before any fallible caller observation.
            if effect:
                self._effect_calls.append(call)
            cancelled = effect and self._effects_cancelled.is_set()
        if cancelled:
            try:
                self._signal_call(call)
            except BaseException as error:
                self.cleanup_errors.append(error)
            raise SandboxError("original effect cancelled during Call creation")
        result = self._observe_call(call)
        if inspect.iscoroutine(result):
            result.close()
        _require(result is None, "actual Call observer must retain and return None")

    def _rpc(self, method, request, cap):
        self._current_transport()
        remaining = cap.check()
        _require(method in {"GetGatewayInfo", "CreateSandbox", "GetSandbox",
                            "StopSandbox", "DeleteSandbox"},
                 "fixed ordinary resource RPC required")
        self._reserve_call(effect=cap is self._effect)
        try:
            call = getattr(self._stub, method).future(request, timeout=remaining)
        except BaseException as error:
            if self.first_error is None:
                self.first_error = error
            raise  # Unknown attempt retained by the consumed slot and original owner.
        try:
            self._retain_call(call, effect=cap is self._effect)
            response = call.result(timeout=cap.check())
            cap.check()
            self._current_transport()
            return response
        except BaseException as error:
            if self.first_error is None:
                self.first_error = error
            # Request cancellation does not prove no-send, terminal or cleanup.
            try:
                self._signal_call(call)
            except BaseException as secondary:
                self.cleanup_errors.append(secondary)
            raise

    def create(self):
        self._effect.check()
        _require(self.first_error is None, "original resource failure is retained; no new effects")
        _require("create" not in self._attempts, "original create may not be replayed or adopted")
        # Compatibility only; not user permission, kernel/SVID or image proof.
        info = self._rpc("GetGatewayInfo", pb.GetGatewayInfoRequest(), self._effect)
        _require(type(info) is pb.GetGatewayInfoResponse
                 and info.supports_original_sandbox_resources
                 and len(info.compute_drivers) == 1
                 and info.compute_drivers[0].name == self._expected_compute_driver,
                 "gateway/driver original-resource protocol unavailable; no allocation sent")
        self._attempts.add("create")  # Once before the first possible Create send.
        response = self._rpc("CreateSandbox", pb.CreateSandboxRequest(
            workspace_scope=_workspace_scope(self.workspace), name=_WIRE_PREFIX + self.name,
            spec=pb.SandboxSpec.FromString(self._spec), request_id=self.create_request_id,
            original_owned_resource=True, expected_compute_driver=self._expected_compute_driver,
            original_deadline_unix_millis=self._effect.deadline),
            self._effect)
        _require(type(response) is pb.SandboxResponse
                 and _uuid(response.sandbox.metadata.id)
                 and response.sandbox.metadata.name == self.name
                 and response.sandbox.metadata.workspace == self.workspace,
                 "original Create response is unavailable or mismatched")
        self._sandbox_id = response.sandbox.metadata.id
        self.sandbox = _sandbox_ref(response.sandbox, response.service_urls)
        return self.sandbox

    def observe_allocation(self, *, for_cleanup=False):
        """Observe only the genuine original record; unavailable is never READY."""
        if not for_cleanup:
            _require(self.first_error is None, "original observation failure remains retained")
        try:
            return self._observe_allocation(for_cleanup=for_cleanup)
        except BaseException as error:
            if self.first_error is None:
                self.first_error = error
            raise

    def _observe_allocation(self, *, for_cleanup=False):
        """Read the actual first allocation retained by the original producer."""
        _require(self._sandbox_id is not None and type(for_cleanup) is bool,
                 "original Create result and explicit read scope required")
        _require(for_cleanup or not self._cleanup_only,
                 "cleanup-only observation cannot acquire effect authority")
        cap = self._cleanup if for_cleanup else self._effect
        response = self._rpc("GetSandbox", pb.GetSandboxRequest(
            workspace_scope=_workspace_scope(self.workspace), name=_WIRE_PREFIX + self.name,
            expected_sandbox_id=self._sandbox_id,
            original_create_request_id=self.create_request_id,
            expected_allocation_id=self._allocation or "",
            original_deadline_unix_millis=cap.deadline), cap)
        _require(type(response) is pb.SandboxResponse and response.HasField("original_allocation"),
                 "source-owned first allocation is unavailable")
        original = response.original_allocation
        _require((original.sandbox_id, original.name, original.create_request_id)
                 == (self._sandbox_id, self.name, self.create_request_id)
                 and len(original.runtime_id.encode()) <= 256,
                 "original created allocation association is missing or foreign")
        if response.HasField("sandbox"):
            _require(response.sandbox.metadata.id == self._sandbox_id
                     and response.sandbox.metadata.name == self.name
                     and response.sandbox.metadata.workspace == self.workspace,
                     "original allocation read returned a replacement")
            self.sandbox = _sandbox_ref(response.sandbox)
        else:
            _require(for_cleanup, "original metadata is unavailable for effects")
        if not original.runtime_id:
            _require(self._allocation is None and not original.HasField("current"),
                     "previously retained CID is missing or malformed; no adoption")
            # A genuine original record with no first allocation is DATA only.
            # Missing response/record/admission/transport never reaches here.
            return None
        if self._allocation is None:
            self._allocation = original.runtime_id  # Actual first CID only.
        _require(original.runtime_id == self._allocation,
                 "original allocation changed; no current CID adoption")
        if for_cleanup:
            if self._main is None:
                self._cleanup_only = True
            return self.sandbox
        if not original.HasField("current") or not original.current:
            return None
        if not (response.sandbox.status.agent_pod == self._allocation
                and _uuid(response.sandbox.status.main_process_instance_id)
                and original.main_process_instance_id == response.sandbox.status.main_process_instance_id
                and _uuid(original.owner_session_id)):
            return None  # No current initialized original connection observed.
        if self._main is None:
            self._main = original.main_process_instance_id
            self._owner_session = original.owner_session_id
        _require((original.main_process_instance_id, original.owner_session_id)
                 == (self._main, self._owner_session),
                 "original main/session changed; no reconnect adoption")
        return self.sandbox

    def wait_allocation(self, *, poll_interval=0.25):
        """Only bounded reads under the SAME original effect cap."""
        _require(type(poll_interval) in (int, float) and math.isfinite(poll_interval)
                 and 0 < poll_interval <= 5,
                 "finite bounded original-allocation polling required")
        while True:
            self._effect.check()
            observed = self.observe_allocation()
            if observed is not None:
                return observed
            time.sleep(min(poll_interval, self._effect.check()))

    def open_exec(self, command, *, request_id, tty=False, cols=80, rows=24,
                  workdir=None, env=None, max_input_bytes=4 << 20, max_output_bytes=4 << 20):
        _require(not self._cleanup_only and self._allocation is not None and self._main is not None,
                 "observe original first allocation before ordinary effects")
        self._effect.check()
        _require(self.first_error is None, "original resource failure is retained; no new effects")
        _require(_uuid(request_id) and request_id not in self._attempts,
                 "one actual original exec operation ID required")
        self._attempts.add(request_id)
        operation = OrdinaryExec(self, command, request_id=request_id, tty=tty,
            cols=cols, rows=rows, workdir=workdir, env=env,
            max_input_bytes=max_input_bytes, max_output_bytes=max_output_bytes)
        self._streams.append(operation)  # Before start, including failed/unknown.
        operation._start()
        return operation

    def _cleanup_request(self):
        self._cleanup.check()
        _require(self._sandbox_id is not None and self._allocation is not None,
                 "retain unknown original create/allocation; no name cleanup fallback")

    def stop(self):
        self._signal_before_cleanup()
        self._cleanup_request()
        _require("stop" not in self._attempts, "original Stop may not be replayed")
        self._attempts.add("stop")
        response = self._rpc("StopSandbox", pb.StopSandboxRequest(
            workspace_scope=_workspace_scope(self.workspace), name=_WIRE_PREFIX + self.name,
            request_id=self.stop_request_id, expected_sandbox_id=self._sandbox_id,
            expected_allocation_id=self._allocation,
            original_create_request_id=self.create_request_id,
            original_deadline_unix_millis=self._cleanup.deadline), self._cleanup)
        _require(type(response) is pb.SandboxResponse
                 and response.sandbox.metadata.id == self._sandbox_id,
                 "original Stop result is unknown or mismatched")
        return _sandbox_ref(response.sandbox)

    def delete(self):
        self._signal_before_cleanup()
        self._cleanup_request()
        _require("delete" not in self._attempts, "original Delete may not be replayed")
        self._attempts.add("delete")
        request = pb.DeleteSandboxRequest(
            workspace_scope=_workspace_scope(self.workspace), name=_WIRE_PREFIX + self.name,
            request_id=self.delete_request_id, expected_sandbox_id=self._sandbox_id,
            original_create_request_id=self.create_request_id,
            expected_allocation_id=self._allocation, allow_missing=True,
            original_deadline_unix_millis=self._cleanup.deadline)
        self._delete_wire = request.SerializeToString(deterministic=True)
        response = self._rpc("DeleteSandbox", request, self._cleanup)
        _require(isinstance(response, pb.DeleteSandboxResponse)
                 and response.sandbox_id == self._sandbox_id,
                 "original Delete target is unconfirmed; cleanup remains unknown")
        return response

    def observe_cleanup(self):
        self._cleanup_request()
        _require("delete" in self._attempts, "actual original Delete attempt required")
        response = self._rpc("GetSandbox", pb.GetSandboxRequest(
            workspace_scope=_workspace_scope(self.workspace), name=_WIRE_PREFIX + self.name,
            expected_sandbox_id=self._sandbox_id, expected_allocation_id=self._allocation,
            original_create_request_id=self.create_request_id,
            original_delete_request_id=self.delete_request_id,
            original_deadline_unix_millis=self._cleanup.deadline,
            original_delete_request=pb.DeleteSandboxRequest.FromString(self._delete_wire)),
            self._cleanup)
        _require(type(response) is pb.SandboxResponse and response.HasField("cleanup_observation"),
                 "actual original cleanup observation unavailable; retain UNKNOWN")
        value = response.cleanup_observation
        _require((value.sandbox_id, value.name, value.create_request_id,
                  value.delete_request_id, value.runtime_id)
                 == (self._sandbox_id, self.name, self.create_request_id,
                     self.delete_request_id, self._allocation)
                 and value.scope == "original-docker-owned-resources/1"
                 and len(value.resources) <= 512
                 and all(0 < len(row.kind.encode()) <= 64
                         and len(row.resource_id.encode()) <= 256
                         and row.state in (0, 1, 2, 3) for row in value.resources)
                 and len({(row.kind, row.resource_id) for row in value.resources}) == len(value.resources),
                 "original cleanup identity/census is foreign or malformed")
        return OwnedCleanupSnapshot(_issuer=_ISSUER, owner=self, wire=value)

    def _signal_call(self, call):
        with self._registry_lock:
            if any(original is call for original in self._cancel_signals):
                return
            self._cancel_signals.append(call)  # Once before a fallible signal.
        call.cancel()  # No registry/currentness lock is held here.

    def _signal_before_cleanup(self):
        try:
            self.cancel_effects()
        except BaseException as error:
            # All originals were tried. A signal error does not prevent the
            # separately captured cleanup attempt or turn unknown into success.
            if self.first_error is None:
                self.first_error = error
            self.cleanup_errors.append(error)

    def cancel_effects(self):
        """Only signal original streams; no new effect permission is required."""
        first = None
        self._effects_cancelled.set()  # Before snapshot, joins or callbacks.
        with self._registry_lock:
            operations, calls = tuple(self._streams), tuple(self._effect_calls)
        for operation in operations:
            try:
                operation._closed.set()
            except BaseException as error:
                if first is None:
                    first = error
        for call in calls:
            try:
                self._signal_call(call)
            except BaseException as error:
                if first is None:
                    first = error
                self.cleanup_errors.append(error)
        if first is not None:
            raise first


class OrdinaryExec:
    """One original live RPC; no retry, reattach or second runtime."""
    def __init__(self, owner, command, *, request_id, tty, cols, rows, workdir, env,
                 max_input_bytes, max_output_bytes):
        command = tuple(command)
        _require(type(owner) is OwnedSandboxSession and type(tty) is bool
                 and command and len(command) <= 1024
                 and all(type(x) is str and "\0" not in x and len(x.encode()) <= 32768 for x in command)
                 and sum(len(x.encode()) for x in command) <= 128 << 10
                 and all(type(x) is int and 1 <= x <= 65535 for x in (cols, rows))
                 and all(type(x) is int and 0 < x <= _MAX_STREAM_BYTES
                         for x in (max_input_bytes, max_output_bytes)),
                 "bounded original ordinary exec/TTY arguments required")
        self.owner, self._cap, self.request_id = owner, owner._effect, request_id
        self._limits = max_input_bytes, max_output_bytes
        self._input_bytes = self._output_bytes = 0
        self._queue = queue.Queue(maxsize=1)
        self._closed = threading.Event()
        self._call = None
        self._started = self._reader_started = self._input_end_requested = False
        self._reader_active = False
        self._reader_lock = threading.Lock()
        self._drained_bytes = 0
        self.exit_code = None
        self.transport_eof = False
        self.first_error = None
        self._request = pb.ExecSandboxRequest(
            workspace_scope=_workspace_scope(owner.workspace), sandbox=_WIRE_PREFIX + owner.name,
            command=command, request_id=request_id, tty=tty, cols=cols, rows=rows,
            workdir=workdir or "", environment=dict(env or {}), no_login_shell=True,
            expected_sandbox_id=owner._sandbox_id, expected_allocation_id=owner._allocation,
            original_create_request_id=owner.create_request_id,
            expected_main_process_instance_id=owner._main,
            expected_owner_session_id=owner._owner_session,
            ordinary_deadline_unix_millis=self._cap.deadline)

    def _frames(self):
        if self._closed.is_set() or self.owner._effects_cancelled.is_set():
            return
        self._cap.time_left()
        if self._closed.is_set() or self.owner._effects_cancelled.is_set():
            return
        yield pb.ExecSandboxInput(start=self._request)
        while not self._closed.is_set():
            try:
                value = self._queue.get(timeout=min(0.1, self._cap.time_left()))
            except queue.Empty:
                continue
            if self._closed.is_set() or self.owner._effects_cancelled.is_set():
                return
            if value is _END:
                return
            self._cap.time_left()  # Includes the latched original refusal; no callbacks here.
            if self._closed.is_set() or self.owner._effects_cancelled.is_set():
                return
            yield value

    def _start(self):
        _require(not self._started, "original exec cannot relaunch")
        self._started = True
        self.owner._current_transport()
        timeout = self._cap.check()
        self.owner._reserve_call()
        try:
            self._call = self.owner._stub.ExecSandboxInteractive(self._frames(), timeout=timeout)
        except BaseException as error:
            self.first_error = error
            if self.owner.first_error is None:
                self.owner.first_error = error
            raise
        try:
            self.owner._retain_call(self._call)
        except BaseException as error:
            self.first_error = error
            if self.owner.first_error is None:
                self.owner.first_error = error
            try:
                self.cancel()
            except BaseException as secondary:
                self.owner.cleanup_errors.append(secondary)
            raise

    def _send(self, frame):
        _require(self._call is not None and not self._closed.is_set() and not self._input_end_requested,
                 "original ordinary exec input is closed")
        self._queue.put(frame, timeout=self._cap.check())
        self._cap.check()

    def send(self, data):
        _require(type(data) is bytes and 0 < len(data) <= _FRAME
                 and self._input_bytes + len(data) <= self._limits[0],
                 "original live stdin exceeds declared bound")
        self._input_bytes += len(data)  # A failed/unknown send is not refunded.
        self._send(pb.ExecSandboxInput(stdin=data))

    def resize(self, cols, rows):
        _require(self._request.tty and all(type(x) is int and 1 <= x <= 65535 for x in (cols, rows)),
                 "original TTY resize required")
        self._send(pb.ExecSandboxInput(resize=pb.ExecSandboxWindowResize(cols=cols, rows=rows)))

    def close_stdin(self):
        # Preserve accepted input ordering: EOF follows the original bounded
        # queue, while cancellation may stop it without claiming delivery.
        _require(not self._input_end_requested and not self._closed.is_set(),
                 "original stdin EOF already requested")
        self._input_end_requested = True
        self._queue.put(_END, timeout=self.owner._cleanup.check())

    def cancel(self):
        self._closed.set()
        if self._call is not None:
            self.owner._signal_call(self._call)

    def events(self):
        from .sandbox import ExecChunk, ExecResult
        _require(self._call is not None, "original ordinary exec Call is unavailable")
        with self._reader_lock:
            _require(not self._reader_started and not self._reader_active,
                     "original ordinary exec has one retained output reader")
            self._reader_active = True
            self._reader_started = True
        try:
            for event in self._call:
                self._cap.check()
                kind = event.WhichOneof("payload")
                _require(self.exit_code is None, "ordinary exec event after terminal")
                if kind in ("stdout", "stderr"):
                    data = getattr(event, kind).data
                    self._output_bytes += len(data)
                    _require(len(data) <= _FRAME and self._output_bytes + self._drained_bytes <= self._limits[1],
                             "ordinary exec output exceeds declared logical bound")
                    yield ExecChunk(kind, data)
                elif kind == "exit":
                    self.exit_code = event.exit.exit_code
                else:
                    raise SandboxError("unsupported ordinary exec event")
            self.transport_eof = True
            _require(self.exit_code is not None, "ordinary exec EOF without actual SSH terminal")
            yield ExecResult(self.exit_code, "", "")
        except BaseException as error:
            if self.first_error is None:
                self.first_error = error
            if self.owner.first_error is None:
                self.owner.first_error = error
            try:
                self.owner.cancel_effects()
            except BaseException as secondary:
                self.owner.cleanup_errors.append(secondary)
            raise
        finally:
            with self._reader_lock:
                self._reader_active = False

    def drain(self):
        """Bounded drain of the SAME original Call after all owners are signalled.

        A transport error, budget refusal or missing SSH terminal remains
        unknown. This never refunds output or proves physical disposal.
        """
        _require(self._call is not None, "original Call is unavailable")
        with self._reader_lock:
            _require(not self._reader_active, "original reader must finish before drain")
            self._reader_active = True
        try:
            try:
                self.owner.cancel_effects()
            except BaseException as error:
                if self.first_error is None:
                    self.first_error = error
                self.owner.cleanup_errors.append(error)
            while not self.transport_eof:
                self.owner._cleanup.check()
                try:
                    event = next(self._call)
                except StopIteration:
                    self.transport_eof = True
                    break
                kind = event.WhichOneof("payload")
                if kind in ("stdout", "stderr"):
                    data = getattr(event, kind).data
                    self._drained_bytes += len(data)  # Never accepted or refunded.
                    _require(len(data) <= _FRAME and self._output_bytes + self._drained_bytes <= self._limits[1],
                             "original aggregate output bound exhausted; retain unknown Call")
                elif kind == "exit":
                    _require(self.exit_code is None, "duplicate original SSH terminal")
                    self.exit_code = event.exit.exit_code
                else:
                    raise SandboxError("unsupported original drain event")
            return self.terminal
        except BaseException as error:
            if self.first_error is None:
                self.first_error = error
            self.owner.cleanup_errors.append(error)
            raise
        finally:
            with self._reader_lock:
                self._reader_active = False

    @property
    def terminal(self):
        # Actual SSH terminal+RPC EOF only, NOT whole-resource/process disposal.
        return self.exit_code is not None and self.transport_eof
