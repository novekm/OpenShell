# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Changed guarded-client framing only; all peers and credentials are inert.

These cases do not establish TLS, native admission, kernel enforcement or a
model invocation. They exercise the actual SDK parser/constructor with genuine
generated messages after normal protocol generation. No source test has been
executed in the current exclusive TF build window.
"""
from __future__ import annotations

import hashlib
import pathlib
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

import grpc

from openshell._proto import openshell_pb2 as pb
from openshell.sandbox import SandboxClient, SandboxError, TlsConfig


class _Stream:
    def __init__(self, size, extra=0):
        self.size, self.extra, self.cancelled = size, extra, False

    def __iter__(self):
        for _ in range(self.size // 65536):
            yield pb.ExecSandboxEvent(stdout=pb.ExecSandboxStdout(data=b"x" * 65536))
        if self.extra:
            yield pb.ExecSandboxEvent(stdout=pb.ExecSandboxStdout(data=b"x" * self.extra))
        yield pb.ExecSandboxEvent(exit=pb.ExecSandboxExit(exit_code=0))

    def cancel(self):
        self.cancelled = True


class _ReadFuture:
    def __init__(self, response, hook=None):
        self.response, self.hook = response, hook
        self.cancelled, self.result_timeouts = False, []

    def result(self, timeout):
        self.result_timeouts.append(timeout)
        if self.cancelled:
            raise grpc.FutureCancelledError()
        if self.hook is not None:
            self.hook()
        return self.response

    def cancel(self):
        self.cancelled = True


class _UnaryRead:
    def __init__(self, peer, config):
        self.peer, self.config = peer, config
        self.sync_calls, self.future_calls = 0, 0
        self.futures = []

    def _response(self):
        if self.config == "gateway":
            return pb.GetGatewayInfoResponse(
                gateway_version="9999.0.0",
                supports_guarded_exec_network_admission=self.peer.admission_support,
            )
        if self.config:
            return pb.GetSandboxConfigResponse(
                supports_guarded_exec=self.peer.support,
                supports_guarded_exec_network=self.peer.network_support,
                configuration_admitted=True,
                configuration_instance_id="10000000-0000-4000-8000-000000000003",
                version=1, policy_hash="a" * 64, config_revision=2, provider_env_revision=3,
                provider_attachment_epoch="10000000-0000-4000-8000-000000000004",
            )
        return pb.GetSandboxProviderStatusResponse()

    def __call__(self, request, timeout):
        self.sync_calls += 1
        self.request, self.timeout = request, timeout
        return self._response()

    def future(self, request, timeout):
        self.future_calls += 1
        self.request, self.timeout = request, timeout
        future = _ReadFuture(self._response(), self.peer.read_hook)
        self.futures.append(future)
        return future


class _MappedUnary:
    def __init__(self, read):
        self.read = read

    def __call__(self, request, timeout):
        return self.read(request, timeout)

    def future(self, request, timeout):
        del request, timeout
        raise AssertionError("mapped unary future would hide its synchronous wait")


class _MappedPeer:
    def __init__(self, peer):
        self.peer = peer
        self.GetSandboxConfig = _MappedUnary(peer.GetSandboxConfig)
        self.GetSandboxProviderStatus = _MappedUnary(peer.GetSandboxProviderStatus)
        self.GetGatewayInfo = _MappedUnary(peer.GetGatewayInfo)

    def ExecSandboxInteractive(self, frames, timeout):
        return self.peer.ExecSandboxInteractive(frames, timeout)


class _Peer:
    def __init__(self, *, support=True, network_support=False, admission_support=False,
                 output=16 * 1024 * 1024, extra=0, lost_ack=False):
        self.support, self.output, self.extra, self.lost_ack = support, output, extra, lost_ack
        self.network_support = network_support
        self.admission_support, self.create_calls = admission_support, 0
        self.calls, self.frames, self.stream = 0, [], None
        self.read_hook = None
        self.GetSandboxConfig = _UnaryRead(self, True)
        self.GetSandboxProviderStatus = _UnaryRead(self, False)
        self.GetGatewayInfo = _UnaryRead(self, "gateway")

    def CreateSandbox(self, request, timeout):
        del request, timeout
        self.create_calls += 1
        return pb.CreateSandboxResponse()

    def ExecSandboxInteractive(self, frames, timeout):
        self.exec_timeout = timeout
        self.calls += 1
        self.frames = list(frames)
        if self.lost_ack:
            raise SandboxError("scripted lost acknowledgment")
        self.stream = _Stream(self.output, self.extra)
        return self.stream


class GuardedExecClientTest(unittest.TestCase):
    def _client(self, peer, *, bearer_token=None, client_credentials=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        material = pathlib.Path(directory.name) / "inert-test-input"
        material.write_bytes(b"inert")
        channel = object()
        mapped_channel, mapped_peer = object(), _MappedPeer(peer)
        with patch("openshell.sandbox.grpc.ssl_channel_credentials", return_value=object()), \
             patch("openshell.sandbox.grpc.secure_channel", return_value=channel) as secure, \
             patch("openshell.sandbox.grpc.intercept_channel", return_value=channel), \
             patch("openshell.sandbox._error_mapping_channel", return_value=mapped_channel), \
             patch("openshell.sandbox.openshell_pb2_grpc.OpenShellStub", side_effect=lambda value: peer if value is channel else mapped_peer):
            client = SandboxClient("fixture.invalid:443", tls=TlsConfig(material, material, material),
                rpc_retries=False, bearer_token=bearer_token, client_credentials=client_credentials)
        self.assertEqual(secure.call_args.kwargs["options"], (("grpc.enable_retries", 0),))
        return client

    @staticmethod
    def _expected(stdin):
        return pb.ExecSandboxPrecondition(
            sandbox_id="10000000-0000-4000-8000-000000000001",
            main_process_instance_id="10000000-0000-4000-8000-000000000002",
            configuration_instance_id="10000000-0000-4000-8000-000000000003",
            policy_version=1, policy_hash="a" * 64, config_revision=2, provider_env_revision=3,
            provider_attachment_epoch="10000000-0000-4000-8000-000000000004",
            process_instance_id="10000000-0000-4000-8000-000000000005",
            timeout_seconds=30, deadline_unix_millis=time.time_ns() // 1_000_000 + 20000,
            stdin_sha256=hashlib.sha256(stdin).hexdigest(),
        )

    def _call(self, client, stdin):
        return client.exec_guarded("fixture", ("fixed-helper",), workspace="fixture",
            request_id="20000000-0000-8000-8000-000000000001", precondition=self._expected(stdin), stdin=stdin)

    def test_full_input_and_response_use_cumulative_streamed_bounds(self):
        peer = _Peer()
        client = self._client(peer)
        stdin = b"z" * (1024 * 1024)
        result = self._call(client, stdin)
        self.assertEqual(len(result.stdout.encode()), 16 * 1024 * 1024)
        self.assertEqual(peer.calls, 1)
        self.assertTrue(peer.stream.cancelled)
        self.assertLess(peer.frames[0].ByteSize(), 1024 * 1024)
        self.assertEqual(peer.frames[0].start.stdin, b"")
        self.assertTrue(all(len(frame.stdin) <= 65536 for frame in peer.frames[1:]))
        self.assertEqual(b"".join(frame.stdin for frame in peer.frames[1:]), stdin)

    def test_old_capability_overflow_and_lost_ack_never_retry_or_truncate(self):
        peer = _Peer(support=False)
        with self.assertRaises(SandboxError):
            self._call(self._client(peer), b"input")
        self.assertEqual(peer.calls, 0)
        peer = _Peer(extra=1)
        with self.assertRaises(SandboxError):
            self._call(self._client(peer), b"input")
        self.assertEqual(peer.calls, 1)
        self.assertTrue(peer.stream.cancelled)
        peer = _Peer(lost_ack=True)
        with self.assertRaises(SandboxError):
            self._call(self._client(peer), b"input")
        self.assertEqual(peer.calls, 1)

    def test_last_currentness_check_can_refuse_before_the_only_rpc(self):
        peer = _Peer(output=0)
        client = self._client(peer)
        stdin = b"input"
        def revoked():
            raise SandboxError("scripted current owner revoked")
        with self.assertRaises(SandboxError):
            client.exec_guarded("fixture", ("fixed-helper",), workspace="fixture",
                request_id="20000000-0000-8000-8000-000000000001",
                precondition=self._expected(stdin), stdin=stdin, before_send=revoked)
        self.assertEqual(peer.calls, 0)
        self.assertIsNone(peer.stream)

    def test_network_origin_is_separately_negotiated_before_effect(self):
        for support, network, required, allowed in (
            (True, False, True, False),
            (False, True, True, False),
            (True, True, 1, False),
            (True, True, True, True),
        ):
            with self.subTest(support=support, network=network, required=required):
                peer = _Peer(support=support, network_support=network, output=0)
                client, stdin = self._client(peer), b"captured"
                def invoke(client=client, stdin=stdin, required=required):
                    return client.exec_guarded("fixture", ("generic-direct-argv",), workspace="fixture",
                        request_id="20000000-0000-8000-8000-000000000001",
                        precondition=self._expected(stdin), stdin=stdin,
                        require_network_origin=required)
                if allowed:
                    self.assertEqual(invoke().exit_code, 0)
                else:
                    with self.assertRaises(SandboxError):
                        invoke()
                self.assertEqual(peer.calls, int(allowed))

    def test_deadline_reads_expose_raw_future_before_wait_and_keep_legacy_reads(self):
        now = 1_900_000_000_000
        for method_name, read_name in (
            ("get_config", "GetSandboxConfig"),
            ("get_provider_status", "GetSandboxProviderStatus"),
        ):
            with self.subTest(method=method_name), patch("openshell.sandbox.time.time_ns", return_value=now * 1_000_000):
                peer = _Peer(output=0)
                client = self._client(peer)
                client._timeout = 2
                observed = []
                def observe(call, observed=observed):
                    self.assertEqual(call.result_timeouts, [])
                    observed.append(call)
                read = getattr(peer, read_name)
                method = getattr(client, method_name)
                response = method("fixture", workspace="fixture", deadline_unix_millis=now + 4500,
                    observe_call=observe)
                self.assertEqual(read.sync_calls, 0)
                self.assertEqual(read.future_calls, 1)
                self.assertEqual(read.timeout, 2)
                self.assertEqual(observed, read.futures)
                self.assertEqual(observed[0].result_timeouts, [2])
                self.assertTrue(observed[0].cancelled)
                self.assertIsNot(response, observed[0].response)
                method("fixture", workspace="fixture")
                self.assertEqual(read.sync_calls, 1)

    def test_cancelled_or_refused_read_observer_prevents_guarded_effect(self):
        for refuse in (False, True):
            with self.subTest(refuse=refuse):
                peer = _Peer(output=0)
                client, stdin, observed = self._client(peer), b"captured", []
                def observe(call, observed=observed, refuse=refuse):
                    observed.append(call)
                    if refuse:
                        raise SandboxError("scripted cancellation before waiting")
                    call.cancel()
                with self.assertRaises(SandboxError):
                    client.exec_guarded("fixture", ("fixed-helper",), workspace="fixture",
                        request_id="20000000-0000-8000-8000-000000000001",
                        precondition=self._expected(stdin), stdin=stdin, observe_call=observe)
                self.assertEqual(peer.calls, 0)
                self.assertEqual(peer.GetSandboxConfig.sync_calls, 0)
                self.assertEqual(peer.GetSandboxConfig.future_calls, 1)
                self.assertTrue(observed[0].cancelled)
                if refuse:
                    self.assertEqual(observed[0].result_timeouts, [])

    def test_expired_or_inconsistent_original_deadlines_never_start_a_read(self):
        now = 1_900_000_000_000
        with patch("openshell.sandbox.time.time_ns", return_value=now * 1_000_000):
            peer = _Peer(output=0)
            client, stdin = self._client(peer), b"captured"
            for deadline in (True, 0, now - 1, now + 120_001):
                with self.subTest(deadline=deadline), self.assertRaises(SandboxError):
                    client.get_config("fixture", workspace="fixture", deadline_unix_millis=deadline)
            for deadline in (now - 1, now + 30_001):
                expected = self._expected(stdin)
                expected.deadline_unix_millis = deadline
                with self.assertRaises(SandboxError):
                    client.exec_guarded("fixture", ("fixed-helper",), workspace="fixture",
                        request_id="20000000-0000-8000-8000-000000000001", precondition=expected, stdin=stdin)
            self.assertEqual(peer.GetSandboxConfig.future_calls, 0)
            self.assertEqual(peer.GetSandboxConfig.sync_calls, 0)
            self.assertEqual(peer.calls, 0)

    def test_capability_read_spends_original_budget_and_expiry_prevents_effect(self):
        for elapsed, allowed in ((7000, True), (20_001, False)):
            clock = [1_900_000_000_000]
            with self.subTest(elapsed=elapsed), patch("openshell.sandbox.time.time_ns", side_effect=lambda clock=clock: clock[0] * 1_000_000):
                peer = _Peer(output=0)
                client, stdin = self._client(peer), b"captured"
                peer.read_hook = lambda clock=clock, elapsed=elapsed: clock.__setitem__(0, clock[0] + elapsed)
                expected = self._expected(stdin)
                def invoke(client=client, expected=expected, stdin=stdin):
                    return client.exec_guarded("fixture", ("fixed-helper",), workspace="fixture",
                        request_id="20000000-0000-8000-8000-000000000001", precondition=expected, stdin=stdin)
                if allowed:
                    self.assertEqual(invoke().exit_code, 0)
                    self.assertEqual(peer.exec_timeout, 13)
                else:
                    with self.assertRaises(SandboxError):
                        invoke()
                self.assertEqual(peer.calls, int(allowed))
                self.assertEqual(peer.GetSandboxConfig.timeout, 20)
                self.assertTrue(peer.GetSandboxConfig.futures[0].cancelled)

    def test_observer_time_reduces_future_wait_without_a_fresh_timeout(self):
        clock = [1_900_000_000_000]
        with patch("openshell.sandbox.time.time_ns", side_effect=lambda: clock[0] * 1_000_000):
            peer = _Peer(output=0)
            client = self._client(peer)
            deadline = clock[0] + 4500
            def observe(call):
                self.assertEqual(call.result_timeouts, [])
                clock[0] += 500
            client.get_config("fixture", workspace="fixture", deadline_unix_millis=deadline, observe_call=observe)
            self.assertEqual(peer.GetSandboxConfig.timeout, 4.5)
            self.assertEqual(peer.GetSandboxConfig.futures[0].result_timeouts, [4])

    def test_expiry_during_last_currentness_hook_prevents_the_only_effect(self):
        clock = [1_900_000_000_000]
        with patch("openshell.sandbox.time.time_ns", side_effect=lambda: clock[0] * 1_000_000):
            peer = _Peer(output=0)
            client, stdin = self._client(peer), b"captured"
            expected = self._expected(stdin)
            def before_send():
                clock[0] += 20_001
            with self.assertRaises(SandboxError):
                client.exec_guarded("fixture", ("fixed-helper",), workspace="fixture",
                    request_id="20000000-0000-8000-8000-000000000001", precondition=expected,
                    stdin=stdin, before_send=before_send)
            self.assertEqual(peer.GetSandboxConfig.future_calls, 1)
            self.assertTrue(peer.GetSandboxConfig.futures[0].cancelled)
            self.assertEqual(peer.calls, 0)

    def test_required_deadline_reads_refuse_unobservable_authentication_sources(self):
        def renewable():
            raise AssertionError("renewable authentication must not run")
        for kwargs in ({"bearer_token": renewable}, {"client_credentials": renewable}):
            with self.subTest(auth=tuple(kwargs)):
                peer = _Peer(output=0)
                client = self._client(peer, **kwargs)
                with self.assertRaises(SandboxError):
                    client.get_config("fixture", workspace="fixture",
                        deadline_unix_millis=time.time_ns() // 1_000_000 + 1000)
                self.assertEqual(peer.GetSandboxConfig.future_calls, 0)
                client.get_config("fixture", workspace="fixture")
                self.assertEqual(peer.GetSandboxConfig.sync_calls, 1)
        peer = _Peer(output=0)
        self._client(peer, bearer_token="already-supplied-inert-token").get_config(
            "fixture", workspace="fixture", deadline_unix_millis=time.time_ns() // 1_000_000 + 1000)
        self.assertEqual(peer.GetSandboxConfig.future_calls, 1)

    def test_static_admission_capability_is_required_before_raw_create_without_retry(self):
        for supported in (False, True):
            with self.subTest(supported=supported):
                peer = _Peer(admission_support=supported, output=0)
                client, observed = self._client(peer), []
                deadline = time.time_ns() // 1_000_000 + 1000
                def observe(call, observed=observed):
                    self.assertEqual(call.result_timeouts, [])
                    observed.append(call)
                def create_required(client=client, deadline=deadline, peer=peer, observe=observe):
                    info = client.require_guarded_exec_network_admission(
                        deadline_unix_millis=deadline, observe_call=observe)
                    self.assertIs(type(info), pb.GetGatewayInfoResponse)
                    self.assertIsNot(info, peer.GetGatewayInfo.futures[0].response)
                    client._raw_read_stub.CreateSandbox(pb.CreateSandboxRequest(),
                        timeout=client._guarded_read_timeout(deadline))
                    return info
                if supported:
                    self.assertTrue(create_required().supports_guarded_exec_network_admission)
                else:
                    with self.assertRaises(SandboxError):
                        create_required()
                self.assertEqual(peer.create_calls, int(supported))
                self.assertEqual(peer.GetGatewayInfo.future_calls, 1)
                self.assertEqual(peer.GetGatewayInfo.sync_calls, 0)
                self.assertEqual(observed, peer.GetGatewayInfo.futures)
                self.assertTrue(observed[0].cancelled)

    def test_static_admission_expiry_and_cancellation_prevent_create(self):
        for mode in ("already_expired", "cancelled", "expires_during_read"):
            clock = [1_900_000_000_000]
            with self.subTest(mode=mode), patch("openshell.sandbox.time.time_ns", side_effect=lambda clock=clock: clock[0] * 1_000_000):
                peer = _Peer(admission_support=True, output=0)
                client = self._client(peer)
                deadline = clock[0] - 1 if mode == "already_expired" else clock[0] + 1000
                if mode == "expires_during_read":
                    peer.read_hook = lambda clock=clock, deadline=deadline: clock.__setitem__(0, deadline + 1)
                def observe(call, mode=mode):
                    if mode == "cancelled":
                        call.cancel()
                with self.assertRaises(SandboxError):
                    client.require_guarded_exec_network_admission(
                        deadline_unix_millis=deadline, observe_call=observe)
                    client._raw_read_stub.CreateSandbox(pb.CreateSandboxRequest(), timeout=1)
                self.assertEqual(peer.create_calls, 0)
                self.assertEqual(peer.GetGatewayInfo.sync_calls, 0)
                self.assertEqual(peer.GetGatewayInfo.future_calls, int(mode != "already_expired"))
                if peer.GetGatewayInfo.futures:
                    self.assertTrue(peer.GetGatewayInfo.futures[0].cancelled)

    def test_guarded_cleanup_status_uses_closed_old_peer_refusing_selector_after_body_expiry(self):
        clock = 1_900_000_000_000
        with patch("openshell.sandbox.time.time_ns", return_value=clock * 1_000_000):
            peer = _Peer(output=0)
            client = self._client(peer)
            original = "20000000-0000-8000-8000-000000000001"
            observed = []
            # This is a new bounded harmless READONLY cleanup observation,
            # independent of an already expired execution/BODY authorization.
            reply = client.get_guarded_exec_status("fixture", workspace="fixture",
                request_id=original, deadline_unix_millis=clock + 1000,
                observe_call=observed.append)
            query = peer.GetSandboxProviderStatus.request
            self.assertEqual(query.guarded_exec_request_id, original)
            self.assertEqual(query.receipt_id, "guarded-exec-status-v1:" + original)
            self.assertEqual(query.provider, "")
            with self.assertRaises(ValueError):
                uuid.UUID(query.receipt_id)  # Old known selector rejects before writes.
            self.assertFalse(reply.HasField("guarded_exec"))  # absent remains unknown
            self.assertEqual(peer.calls, 0)
            self.assertEqual(peer.GetSandboxProviderStatus.future_calls, 1)
            self.assertEqual(peer.GetSandboxProviderStatus.sync_calls, 0)
            self.assertEqual(observed, peer.GetSandboxProviderStatus.futures)
            self.assertTrue(observed[0].cancelled)

    def test_standalone_mode_requires_current_native_network_guard_capability(self):
        peer = _Peer(support=True, network_support=False, output=0)
        expected = self._expected(b"input")
        expected.standalone_process = True
        with self.assertRaises(SandboxError):
            self._client(peer).exec_guarded("fixture", ("generic-direct-argv",), workspace="fixture",
                request_id="20000000-0000-8000-8000-000000000001", precondition=expected,
                stdin=b"input", require_network_origin=False)
        self.assertEqual(peer.calls, 0)

    def test_current_config_mismatch_refuses_before_callback_and_only_effect_rpc(self):
        peer = _Peer(support=True, network_support=True, output=0)
        expected = self._expected(b"input")
        expected.configuration_instance_id = "40000000-0000-4000-8000-000000000001"
        callbacks = []
        with self.assertRaises(SandboxError):
            self._client(peer).exec_guarded("fixture", ("generic-direct-argv",), workspace="fixture",
                request_id="20000000-0000-8000-8000-000000000001", precondition=expected,
                stdin=b"input", before_send=lambda: callbacks.append("called"))
        self.assertEqual(callbacks, [])
        self.assertEqual(peer.calls, 0)
