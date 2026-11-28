# SPDX-License-Identifier: Apache-2.0
"""AUTHORED UNRUN generated-message/source unit cases, never runtime proof.

The actual SandboxClient transport constructor uses inert transport fixtures.
Negative scheduling oracles wrap the real bounded Queue.get and original
reader lock only to order real returns/acquisitions; no product scheduling
hook, fake terminal flag or runtime authority is added. Peer/Call
fixtures describe inert generated messages; they do not authenticate a server,
allocate a sandbox, prove kernel state, or qualify physical cleanup.
"""
import time
import threading
import unittest
from unittest.mock import patch

from openshell._proto import openshell_pb2 as pb
from openshell.sandbox import SandboxClient, SandboxError, TlsConfig


def clone(value):
    return type(value).FromString(value.SerializeToString(deterministic=True))


def uid(last):
    return "10000000-0000-4000-8000-%012d" % last


class Call:
    def __init__(self, value=None, events=()):
        self.value, self.events = value, iter(events)
        self.signals = 0
        self.signal_error = None

    def result(self, timeout):
        assert timeout > 0
        return clone(self.value)

    def cancel(self):
        self.signals += 1
        if self.signal_error:
            raise self.signal_error
        return True

    def __iter__(self):
        return self

    def __next__(self):
        value = next(self.events)
        if isinstance(value, BaseException):
            raise value
        return clone(value)


class Rpc:
    def __init__(self, peer, method):
        self.peer, self.method = peer, method

    def future(self, request, timeout):
        assert timeout > 0
        self.peer.requests.append((self.method, clone(request), timeout))
        value = (self.peer.get_sequence.pop(0) if self.method == "GetSandbox"
                 and self.peer.get_sequence else self.peer.responses[self.method])
        call = Call(value)
        self.peer.calls.append(call)
        return call


class Peer:
    def __init__(self):
        self.requests, self.calls, self.live = [], [], []
        self.get_sequence = []
        sandbox = pb.Sandbox()
        sandbox.metadata.id, sandbox.metadata.name, sandbox.metadata.workspace = uid(1), "workbench", "default"
        sandbox.status.agent_pod, sandbox.status.main_process_instance_id = "original-cid", uid(2)
        self.responses = {
            "GetGatewayInfo": pb.GetGatewayInfoResponse(
                supports_original_sandbox_resources=True,
                compute_drivers=[pb.ComputeDriverInfo(name="docker")]),
            "CreateSandbox": pb.SandboxResponse(sandbox=sandbox),
            "GetSandbox": pb.SandboxResponse(sandbox=sandbox,
                original_allocation=pb.OriginalSandboxAllocation(
                    sandbox_id=uid(1), name="workbench", create_request_id=uid(4),
                    runtime_id="original-cid", current=True,
                    owner_session_id=uid(3), main_process_instance_id=uid(2))),
            "StopSandbox": pb.SandboxResponse(sandbox=sandbox),
            "DeleteSandbox": pb.DeleteSandboxResponse(sandbox_id=uid(1)),
        }
        for method in self.responses:
            setattr(self, method, Rpc(self, method))
        self.events = []

    def ExecSandboxInteractive(self, frames, timeout):
        assert timeout > 0
        call = Call(events=self.events)
        call.frames = frames
        self.calls.append(call)
        self.live.append(call)
        return call


class Channel:
    def close(self):
        pass


class OrdinaryResourceCases(unittest.TestCase):
    def setUp(self):
        self.peer = Peer()
        channel = Channel()
        with patch("openshell.sandbox.grpc.ssl_channel_credentials", return_value=object()), \
             patch("openshell.sandbox.grpc.secure_channel", return_value=channel), \
             patch("openshell.sandbox.grpc.intercept_channel", side_effect=lambda value, *_: value), \
             patch("openshell.sandbox._error_mapping_channel", side_effect=lambda value: value), \
             patch("openshell.sandbox.openshell_pb2_grpc.OpenShellStub", return_value=self.peer):
            self.client = SandboxClient("fixture.invalid:443", tls=TlsConfig(),
                bearer_token="INERT_SOURCE_CASE", rpc_retries=False)
        self.addCleanup(self.client.close)
        self.effect_remaining, self.cleanup_remaining = 10.0, 20.0
        self.deadline = time.time_ns() // 1_000_000 + 10_000
        self.handles = []

    def prepare(self, **changes):
        values = dict(workspace="default", name="workbench", spec=pb.SandboxSpec(),
            expected_compute_driver="docker", create_request_id=uid(4),
            stop_request_id=uid(5), delete_request_id=uid(6),
            deadline_unix_millis=self.deadline,
            remaining_seconds=lambda: self.effect_remaining,
            require_current=lambda: None,
            cleanup_deadline_unix_millis=self.deadline + 10_000,
            cleanup_remaining_seconds=lambda: self.cleanup_remaining,
            require_cleanup_current=lambda: None, observe_call=self.handles.append)
        values.update(changes)
        return self.client.prepare_owned_session(**values)

    def allocated(self):
        owner = self.prepare()
        owner.create()
        owner.observe_allocation()
        return owner

    def test_prepare_is_retained_before_create_and_captures_spec(self):
        spec = pb.SandboxSpec(command=["original"])
        owner = self.prepare(spec=spec)
        self.assertEqual(self.peer.requests, [])
        spec.command[:] = ["changed"]
        owner.create()
        request = self.peer.requests[-1][1]
        self.assertEqual(request.name, "original-owned-v1:workbench")
        self.assertEqual(list(request.spec.command), ["original"])
        self.assertEqual(request.original_deadline_unix_millis, self.deadline)
        self.assertEqual(request.request_id, uid(4))

    def test_missing_protocol_refuses_before_create(self):
        self.peer.responses["GetGatewayInfo"].ClearField("supports_original_sandbox_resources")
        owner = self.prepare()
        with self.assertRaises(SandboxError):
            owner.create()
        self.assertEqual([value[0] for value in self.peer.requests], ["GetGatewayInfo"])

    def test_foreign_or_multiple_driver_refuses_before_create(self):
        for names in (["other"], ["docker", "other"], []):
            self.peer.requests.clear()
            info = self.peer.responses["GetGatewayInfo"]
            del info.compute_drivers[:]
            info.compute_drivers.extend(pb.ComputeDriverInfo(name=name) for name in names)
            with self.assertRaises(SandboxError):
                self.prepare().create()
            self.assertEqual([value[0] for value in self.peer.requests], ["GetGatewayInfo"])

    def test_allocation_refuses_replacement_without_adoption(self):
        owner = self.allocated()
        self.peer.responses["GetSandbox"].original_allocation.runtime_id = "replacement-cid"
        with self.assertRaises(SandboxError):
            owner.observe_allocation()
        self.assertEqual(owner._allocation, "original-cid")

    def test_owner_session_drift_refuses_without_adoption(self):
        owner = self.allocated()
        self.peer.responses["GetSandbox"].original_allocation.owner_session_id = uid(99)
        with self.assertRaises(SandboxError):
            owner.observe_allocation()
        self.assertEqual(owner._owner_session, uid(3))

    def test_missing_first_allocation_cannot_adopt_current_metadata(self):
        owner = self.prepare()
        owner.create()
        self.peer.responses["GetSandbox"].ClearField("original_allocation")
        with self.assertRaises(SandboxError):
            owner.observe_allocation()
        self.assertIsNone(owner._allocation)

    def test_live_start_stdin_resize_eof_keep_original_context(self):
        owner = self.allocated()
        stream = owner.open_exec(["cat"], request_id=uid(7), tty=True)
        call = self.peer.live[-1]
        start = next(call.frames).start
        self.assertEqual((start.expected_sandbox_id, start.expected_allocation_id,
            start.expected_owner_session_id, start.expected_main_process_instance_id),
            (uid(1), "original-cid", uid(3), uid(2)))
        self.assertFalse(start.HasField("precondition"))
        self.assertEqual(start.ordinary_deadline_unix_millis, self.deadline)
        stream.send(b"real-input")
        self.assertEqual(next(call.frames).stdin, b"real-input")
        stream.resize(90, 30)
        self.assertEqual((next(call.frames).resize.cols), 90)
        stream.close_stdin()
        with self.assertRaises(StopIteration):
            next(call.frames)
        self.assertFalse(stream.terminal)

    def test_actual_exit_and_transport_eof_are_only_stream_terminal(self):
        self.peer.events = [pb.ExecSandboxEvent(stdout=pb.ExecSandboxStdout(data=b"output")),
                            pb.ExecSandboxEvent(exit=pb.ExecSandboxExit(exit_code=0))]
        stream = self.allocated().open_exec(["inert"], request_id=uid(7))
        values = list(stream.events())
        self.assertEqual(values[0].data, b"output")
        self.assertEqual(values[-1].exit_code, 0)
        self.assertTrue(stream.terminal)

    def test_eof_without_ssh_exit_is_unknown(self):
        stream = self.allocated().open_exec(["inert"], request_id=uid(7))
        with self.assertRaises(SandboxError):
            list(stream.events())
        self.assertFalse(stream.terminal)

    def test_read_failure_signals_all_original_calls_even_first_signal_raises(self):
        original = RuntimeError("original inert read failure")
        self.peer.events = [original]
        owner = self.allocated()
        first = owner.open_exec(["inert"], request_id=uid(7))
        second = owner.open_exec(["inert"], request_id=uid(8))
        cancel_error = RuntimeError("unknown original cancellation")
        self.peer.live[0].signal_error = cancel_error
        with self.assertRaises(RuntimeError) as caught:
            list(first.events())
        self.assertIs(caught.exception, original)
        self.assertIs(first.first_error, original)
        self.assertIs(owner.first_error, original)
        self.assertEqual([call.signals for call in self.peer.live], [1, 1])
        owner.cancel_effects()
        self.assertEqual([call.signals for call in self.peer.live], [1, 1])
        self.assertIn(cancel_error, owner.cleanup_errors)
        self.assertFalse(second.terminal)
        self.assertTrue(all(any(value is call for value in owner._calls)
                            for call in self.handles))

    def test_effect_expiry_keeps_original_cleanup_cap_and_id(self):
        owner = self.allocated()
        stream = owner.open_exec(["inert"], request_id=uid(7))
        self.effect_remaining = -1
        with self.assertRaises(SandboxError):
            owner.open_exec(["inert"], request_id=uid(8))
        owner.stop()
        request = self.peer.requests[-1][1]
        self.assertEqual((request.expected_sandbox_id, request.expected_allocation_id),
                         (uid(1), "original-cid"))
        self.assertEqual(request.original_deadline_unix_millis, self.deadline + 10_000)
        self.assertEqual(self.peer.live[0].signals, 1)
        self.assertFalse(stream.terminal)

    def test_old_allow_missing_delete_does_not_settle_or_replay(self):
        owner = self.allocated()
        self.peer.responses["DeleteSandbox"].sandbox_id = ""
        with self.assertRaises(SandboxError):
            owner.delete()
        with self.assertRaises(SandboxError):
            owner.delete()
        self.assertEqual(sum(method == "DeleteSandbox" for method, *_ in self.peer.requests), 1)

    def test_cleanup_observation_requires_actual_complete_census_and_metadata(self):
        owner = self.allocated()
        owner.delete()
        observed = pb.OwnedCleanupObservation(sandbox_id=uid(1), name="workbench",
            create_request_id=uid(4), delete_request_id=uid(6), runtime_id="original-cid",
            census_complete=True, retained_tasks_settled=True, gateway_metadata_absent=False,
            scope="original-docker-owned-resources/1",
            resources=[pb.OwnedCleanupResource(kind="main-container", resource_id="original-cid",
                state=pb.OWNED_RESOURCE_STATE_OBSERVED_ABSENT)])
        self.peer.responses["GetSandbox"] = pb.SandboxResponse(cleanup_observation=observed)
        self.assertFalse(owner.observe_cleanup().settled)
        observed.gateway_metadata_absent = True
        self.peer.responses["GetSandbox"].cleanup_observation.CopyFrom(observed)
        self.assertTrue(owner.observe_cleanup().settled)  # Inert decoder predicate only.
        self.peer.responses["GetSandbox"].cleanup_observation.ClearField("census_complete")
        self.assertFalse(owner.observe_cleanup().settled)

    def test_partial_output_fault_retains_raw_call_and_bounded_same_call_drain(self):
        self.peer.events = [pb.ExecSandboxEvent(stdout=pb.ExecSandboxStdout(data=b"too-long")),
                            pb.ExecSandboxEvent(exit=pb.ExecSandboxExit(exit_code=7))]
        owner = self.allocated()
        stream = owner.open_exec(["inert"], request_id=uid(7), max_output_bytes=1)
        with self.assertRaises(SandboxError):
            list(stream.events())
        original = stream.first_error
        self.assertEqual(stream._output_bytes, 8)
        self.assertTrue(stream.drain())
        self.assertIs(stream.first_error, original)
        self.assertIn(stream._call, owner._calls)
        self.assertEqual(stream._call.signals, 1)

    def test_missing_original_create_result_never_falls_back_to_name_cleanup(self):
        self.peer.responses["CreateSandbox"].ClearField("sandbox")
        owner = self.prepare()
        with self.assertRaises(SandboxError):
            owner.create()
        with self.assertRaises(SandboxError):
            owner.delete()
        self.assertFalse(any(method == "DeleteSandbox" for method, *_ in self.peer.requests))

    def test_original_pending_then_real_bound_observation_uses_only_read_polling(self):
        owner = self.prepare()
        owner.create()
        ready = clone(self.peer.responses["GetSandbox"])
        pending = clone(ready)
        pending.original_allocation.ClearField("runtime_id")
        pending.original_allocation.ClearField("current")
        pending.original_allocation.ClearField("owner_session_id")
        pending.original_allocation.ClearField("main_process_instance_id")
        pending.sandbox.status.ClearField("agent_pod")
        pending.sandbox.status.ClearField("main_process_instance_id")
        self.peer.get_sequence = [pending, ready]
        value = owner.wait_allocation(poll_interval=0.001)
        self.assertEqual(value.id, uid(1))
        self.assertEqual(owner._allocation, "original-cid")
        self.assertIsNone(owner.first_error)
        self.assertEqual([method for method, *_ in self.peer.requests],
                         ["GetGatewayInfo", "CreateSandbox", "GetSandbox", "GetSandbox"])
        self.assertTrue(all(request.original_deadline_unix_millis == self.deadline
            for method, request, _ in self.peer.requests if method == "GetSandbox"))

    def test_pending_expiry_never_sends_another_read_or_effect(self):
        owner = self.prepare()
        owner.create()
        self.effect_remaining = 0
        before = tuple(self.peer.requests)
        with self.assertRaises(SandboxError):
            owner.wait_allocation()
        self.assertEqual(tuple(self.peer.requests), before)
        self.assertIsNone(owner._allocation)

    def test_previous_cid_loss_cannot_adopt_current_metadata(self):
        owner = self.allocated()
        self.peer.responses["GetSandbox"].original_allocation.ClearField("runtime_id")
        self.peer.responses["GetSandbox"].original_allocation.ClearField("current")
        with self.assertRaises(SandboxError):
            owner.observe_allocation()
        self.assertEqual(owner._allocation, "original-cid")

    def test_cleanup_only_view_cannot_enable_effects(self):
        # A separately retained owner deliberately chooses cleanup-only facts.
        fresh = self.prepare()
        fresh.create()
        fresh.observe_allocation(for_cleanup=True)
        with self.assertRaises(SandboxError):
            fresh.open_exec(["inert"], request_id=uid(7))
        with self.assertRaises(SandboxError):
            fresh.wait_allocation()

    def test_original_current_owner_refusal_prevents_any_rpc(self):
        original = RuntimeError("original owner was revoked")
        def current():
            raise original
        with self.assertRaises(RuntimeError) as caught:
            self.prepare(require_current=current)
        self.assertIs(caught.exception, original)
        self.assertEqual(self.peer.requests, [])
        self.assertEqual(self.handles, [])

    def test_refused_original_cleanup_cap_cannot_be_reopened(self):
        owner = self.allocated()
        self.cleanup_remaining = 0
        with self.assertRaises(SandboxError):
            owner.delete()
        original = owner._cleanup.failure
        self.cleanup_remaining = 10
        with self.assertRaises(SandboxError) as caught:
            owner.delete()
        self.assertIs(caught.exception, original)
        self.assertFalse(any(method == "DeleteSandbox" for method, *_ in self.peer.requests))

    def test_latched_original_refusal_prevents_first_start_from_actual_iterator(self):
        state = {"failure": None}
        def current():
            if state["failure"] is not None:
                raise state["failure"]
        owner = self.prepare(require_current=current)
        owner.create()
        owner.observe_allocation()
        stream = owner.open_exec(["inert"], request_id=uid(7))
        call = self.peer.live[-1]
        original = RuntimeError("original current owner refused")
        state["failure"] = original
        with self.assertRaises(RuntimeError) as caught:
            owner.open_exec(["inert"], request_id=uid(8))
        self.assertIs(caught.exception, original)
        state["failure"] = None
        with self.assertRaises(RuntimeError) as caught:
            next(call.frames)
        self.assertIs(caught.exception, original)
        self.assertIn(call, owner._calls)
        owner.cancel_effects()
        owner.cancel_effects()
        self.assertEqual(call.signals, 1)
        self.assertFalse(stream.terminal)

    def test_latched_original_refusal_prevents_queued_stdin_without_refund(self):
        owner = self.allocated()
        stream = owner.open_exec(["inert"], request_id=uid(7), tty=True)
        call = self.peer.live[-1]
        self.assertEqual(next(call.frames).WhichOneof("payload"), "start")
        stream.send(b"original-queued")
        self.effect_remaining = 0
        with self.assertRaises(SandboxError) as caught:
            stream.resize(100, 40)
        original = caught.exception
        self.effect_remaining = 10
        with self.assertRaises(SandboxError) as caught:
            next(call.frames)
        self.assertIs(caught.exception, original)
        self.assertEqual(stream._input_bytes, len(b"original-queued"))
        self.assertIn(call, owner._calls)
        owner.cancel_effects()
        self.assertEqual(call.signals, 1)
        self.assertFalse(stream.terminal)

    def test_known_cancel_during_real_queue_wait_prevents_new_yield(self):
        owner = self.allocated()
        stream = owner.open_exec(["inert"], request_id=uid(7))
        call = self.peer.live[-1]
        self.assertEqual(next(call.frames).WhichOneof("payload"), "start")
        waiting, dequeued, release, finished = (
            threading.Event(), threading.Event(), threading.Event(), threading.Event())
        original_get = stream._queue.get
        result = []
        def held_get(*args, **kwargs):
            waiting.set()
            value = original_get(*args, **kwargs)  # The original real bounded wait.
            dequeued.set()
            if not release.wait(1):
                raise AssertionError("bounded case release missing")
            return value
        def advance():
            try:
                result.append(next(call.frames))
            except BaseException as error:
                result.append(error)
            finally:
                finished.set()
        worker = threading.Thread(target=advance, name="ordinary-source-case-reader")
        with patch.object(stream._queue, "get", side_effect=held_get):
            worker.start()
            try:
                self.assertTrue(waiting.wait(1))
                stream.send(b"original-queued")
                self.assertTrue(dequeued.wait(1))
                owner.cancel_effects()
                release.set()
                self.assertTrue(finished.wait(1))
            finally:
                release.set()
                owner.cancel_effects()
                worker.join(1)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], StopIteration)
        self.assertEqual(stream._input_bytes, len(b"original-queued"))
        self.assertEqual(call.signals, 1)
        self.assertIn(call, owner._calls)
        self.assertFalse(stream.terminal)

    def test_direct_absolute_clock_refusal_is_irreversible_for_original_iterator(self):
        owner = self.allocated()
        stream = owner.open_exec(["inert"], request_id=uid(7))
        call = self.peer.live[-1]
        self.assertGreater(stream._cap.anchor - time.monotonic(), 0)
        with patch("openshell.ordinary_exec.time.time_ns",
                   return_value=(self.deadline + 1) * 1_000_000) as wall:
            with self.assertRaises(SandboxError) as caught:
                stream._cap.time_left()
            original = caught.exception
            self.assertIs(stream._cap.failure, original)
            wall.return_value = (self.deadline - 1_000) * 1_000_000
            with self.assertRaises(SandboxError) as caught:
                stream._cap.time_left()
            self.assertIs(caught.exception, original)
            with self.assertRaises(SandboxError) as caught:
                next(call.frames)
            self.assertIs(caught.exception, original)
        self.assertIn(call, owner._calls)
        owner.cancel_effects()
        self.assertEqual(call.signals, 1)
        self.assertFalse(stream.terminal)

    def test_two_original_event_waiters_reserve_only_one_reader_and_completion(self):
        self.peer.events = [pb.ExecSandboxEvent(exit=pb.ExecSandboxExit(exit_code=0))]
        owner = self.allocated()
        stream = owner.open_exec(["inert"], request_id=uid(7))
        original_lock = stream._reader_lock
        arrived = {name: threading.Event() for name in ("reader-one", "reader-two")}
        release = {name: threading.Event() for name in arrived}
        completed = {name: threading.Event() for name in arrived}
        seen, results, errors = set(), {}, {}
        order_lock = threading.Lock()
        class OrderedOriginalLock:
            def __enter__(self):
                name = threading.current_thread().name
                with order_lock:
                    first = name in arrived and name not in seen
                    seen.add(name)
                if first:
                    # Both generators reach the actual source reservation gate
                    # before either reservation. All acquisitions still use
                    # the same original real Lock, including final release.
                    arrived[name].set()
                    if not release[name].wait(1):
                        raise AssertionError("bounded reader-case release missing")
                original_lock.acquire()
                return self
            def __exit__(self, *_):
                original_lock.release()
        stream._reader_lock = OrderedOriginalLock()
        def read(name):
            try:
                results[name] = list(stream.events())
            except BaseException as error:
                errors[name] = error
            finally:
                completed[name].set()
        workers = [threading.Thread(target=read, args=(name,), name=name) for name in arrived]
        for worker in workers:
            worker.start()
        try:
            self.assertTrue(all(event.wait(1) for event in arrived.values()))
            release["reader-one"].set()
            self.assertTrue(completed["reader-one"].wait(1))
            release["reader-two"].set()
            self.assertTrue(completed["reader-two"].wait(1))
        finally:
            for event in release.values():
                event.set()
            for worker in workers:
                worker.join(1)
        self.assertTrue(all(not worker.is_alive() for worker in workers))
        self.assertEqual(list(results), ["reader-one"])
        self.assertEqual(len(results["reader-one"]), 1)
        self.assertEqual(results["reader-one"][0].exit_code, 0)
        self.assertIsInstance(errors["reader-two"], SandboxError)
        self.assertTrue(stream._reader_started)
        self.assertFalse(stream._reader_active)
        self.assertEqual(len(self.peer.live), 1)
        self.assertIs(stream._call, self.peer.live[0])

    def test_events_and_same_call_drain_share_one_observed_output_budget(self):
        for tail, overflow in ((b"cd", False), (b"cde", True)):
            with self.subTest(overflow=overflow):
                self.peer.events = [
                    pb.ExecSandboxEvent(stdout=pb.ExecSandboxStdout(data=b"ab")),
                    pb.ExecSandboxEvent(stderr=pb.ExecSandboxStderr(data=tail)),
                    pb.ExecSandboxEvent(exit=pb.ExecSandboxExit(exit_code=0))]
                owner = self.allocated()
                stream = owner.open_exec(["inert"], request_id=uid(7), max_output_bytes=4)
                original_call = stream._call
                reader = stream.events()
                self.assertEqual(next(reader).data, b"ab")
                reader.close()  # Release the actual original reader, no fake flag.
                original_failure = stream.first_error
                self.assertEqual(stream._output_bytes, 2)
                if overflow:
                    with self.assertRaises(SandboxError):
                        stream.drain()
                    self.assertFalse(stream.terminal)
                else:
                    self.assertTrue(stream.drain())
                    self.assertTrue(stream.terminal)
                self.assertEqual(stream._output_bytes + stream._drained_bytes, 2 + len(tail))
                self.assertIs(stream.first_error, original_failure)
                self.assertIs(stream._call, original_call)
                self.assertIn(original_call, owner._calls)
                self.assertEqual(original_call.signals, 1)

    def test_drain_first_then_events_retains_prior_observed_output_debt(self):
        for tail, overflow in ((b"cd", False), (b"cde", True)):
            with self.subTest(overflow=overflow):
                self.peer.events = [
                    pb.ExecSandboxEvent(stdout=pb.ExecSandboxStdout(data=b"ab")),
                    pb.ExecSandboxEvent(stderr=pb.ExecSandboxStderr(data=tail)),
                    pb.ExecSandboxEvent(exit=pb.ExecSandboxExit(exit_code=0))]
                held = {"stream": None}
                original = RuntimeError("original cleanup currentness refused")
                def cleanup_current():
                    value = held["stream"]
                    if value is not None and value._drained_bytes >= 2:
                        raise original
                owner = self.prepare(require_cleanup_current=cleanup_current)
                owner.create()
                owner.observe_allocation()
                stream = owner.open_exec(["inert"], request_id=uid(7), max_output_bytes=4)
                held["stream"] = stream
                call = stream._call
                with self.assertRaises(RuntimeError) as caught:
                    stream.drain()  # Real payload charge, then real captured cap refusal.
                self.assertIs(caught.exception, original)
                self.assertIs(stream.first_error, original)
                self.assertEqual((stream._output_bytes, stream._drained_bytes), (0, 2))
                self.assertFalse(stream._reader_started)
                self.assertFalse(stream._reader_active)
                reader = stream.events()
                if overflow:
                    with self.assertRaises(SandboxError):
                        list(reader)
                    self.assertFalse(stream.terminal)
                else:
                    values = list(reader)
                    self.assertEqual(values[0].data, tail)
                    self.assertEqual(values[-1].exit_code, 0)
                    self.assertTrue(stream.terminal)
                self.assertEqual(stream._output_bytes + stream._drained_bytes, 2 + len(tail))
                self.assertIs(stream.first_error, original)
                self.assertIs(owner._cleanup.failure, original)
                self.assertIn(original, owner.cleanup_errors)
                self.assertIs(stream._call, call)
                self.assertIn(call, owner._calls)
                self.assertEqual(call.signals, 1)
