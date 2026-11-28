# SPDX-License-Identifier: Apache-2.0
"""AUTHORED UNRUN generated-message SDK DATA cases; no native identity proof.

TLS construction and the one unary future are inert fixtures. The ordinary
input is opaque generic test data, not an authored Bidi Run or selected Agent.
"""

import hashlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from openshell._proto import openshell_pb2 as pb, sandbox_pb2 as sb
from openshell.guarded_target import GuardedExecTarget, GuardedExecTargetObservation
from openshell.sandbox import SandboxClient, SandboxError, TlsConfig


def copy(value):
    return type(value).FromString(value.SerializeToString(deterministic=True))


class Future:
    def __init__(self, peer):
        self.peer, self.cancelled = peer, False

    def result(self, timeout):
        assert timeout > 0
        value = copy(self.peer.response)
        self.peer.after_read()
        return value

    def cancel(self):
        self.cancelled = True


class Rpc:
    def __init__(self, peer):
        self.peer = peer

    def future(self, request, timeout):
        assert type(request) is pb.GetSandboxProviderStatusRequest and timeout > 0
        self.peer.requests.append(copy(request))
        value = Future(self.peer)
        self.peer.calls.append(value)
        return value


class Peer:
    def __init__(self):
        self.requests, self.calls = [], []
        self.after_read = lambda: None
        self.GetSandboxProviderStatus = Rpc(self)


class Channel:
    def close(self):
        pass


class GuardedTargetTest(unittest.TestCase):
    def setUp(self):
        self.peer = Peer()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        inert = Path(directory.name) / "fixture-not-tls-credentials"
        inert.write_bytes(b"INERT_SOURCE_CASE")
        channel = Channel()
        with patch("openshell.sandbox.grpc.ssl_channel_credentials", return_value=object()), \
             patch("openshell.sandbox.grpc.secure_channel", return_value=channel), \
             patch("openshell.sandbox._error_mapping_channel", side_effect=lambda value: value), \
             patch("openshell.sandbox.openshell_pb2_grpc.OpenShellStub", return_value=self.peer):
            self.client = SandboxClient("fixture.invalid:8080",
                tls=TlsConfig(inert, inert, inert), rpc_retries=False)
        self.addCleanup(self.client.close)
        self.deadline = time.time_ns() // 1_000_000 + 10_000
        self.mono = time.monotonic() + 10
        self.stdin = b'{"operation":"inert-generic-data-only"}\n'
        self.fence = "30000000-0000-4000-8000-000000000006"
        self.session = "30000000-0000-4000-8000-000000000007"
        self.skeleton = pb.ExecSandboxPrecondition(
            sandbox_id="30000000-0000-4000-8000-000000000001",
            main_process_instance_id="30000000-0000-4000-8000-000000000002",
            configuration_instance_id="30000000-0000-4000-8000-000000000003",
            provider_attachment_epoch="30000000-0000-4000-8000-000000000004",
            process_instance_id="30000000-0000-4000-8000-000000000005",
            policy_version=1, policy_hash="a" * 64, config_revision=2,
            provider_env_revision=3)
        config = sb.GetSandboxConfigResponse(workspace="default",
            configuration_admitted=True, supports_guarded_exec=True,
            supports_guarded_exec_network=True, version=1, policy_hash="a" * 64,
            config_revision=2, provider_env_revision=3,
            configuration_instance_id=self.skeleton.configuration_instance_id,
            provider_attachment_epoch=self.skeleton.provider_attachment_epoch,
            guarded_exec_target_precondition=self.skeleton.SerializeToString(deterministic=True),
            guarded_exec_target_session_id=self.session)
        config.policy.version = 1
        self.peer.response = pb.GetSandboxProviderStatusResponse(guarded_exec_target=config)
        self.handles, self.gates = [], []

    def remaining(self):
        return self.mono - time.monotonic()

    def gate(self):
        self.gates.append("original-owner")

    def capture(self, **changes):
        values = dict(sandbox_id=self.skeleton.sandbox_id,
            workspace="default", request_id=self.fence, stdin=self.stdin,
            deadline_unix_millis=self.deadline, remaining_seconds=self.remaining,
            before_send=self.gate, observe_call=self.handles.append)
        values.update(changes)
        return self.client.capture_guarded_exec_target("fixture", **values)

    def test_one_pure_supported_read_retains_observed_ids_and_original_input(self):
        target = self.capture()
        self.assertIs(type(target), GuardedExecTarget)
        self.assertIs(target.client, self.client)
        self.assertIs(target.stdin, self.stdin)
        expected = target.precondition
        for field in ("sandbox_id", "main_process_instance_id", "process_instance_id",
                      "configuration_instance_id", "provider_attachment_epoch"):
            self.assertEqual(getattr(expected, field), getattr(self.skeleton, field))
        self.assertEqual(target.owner_session_id, self.session)
        self.assertEqual(target.sandbox_id, self.skeleton.sandbox_id)
        self.assertEqual(target.request_id, self.fence)
        self.assertEqual(expected.deadline_unix_millis, self.deadline)
        self.assertEqual(expected.stdin_sha256, hashlib.sha256(self.stdin).hexdigest())
        self.assertTrue(expected.standalone_process)
        self.assertEqual(len(self.peer.requests), 1)
        request = self.peer.requests[0]
        self.assertEqual(request.receipt_id, "guarded-exec-target-v1")
        self.assertTrue(request.guarded_exec_target)
        self.assertFalse(request.provider or request.guarded_exec_request_id)
        self.assertEqual(self.handles, self.peer.calls)
        self.assertTrue(all(value.cancelled for value in self.handles))
        self.assertEqual(self.gates, ["original-owner"])
        expected.main_process_instance_id = self.fence
        self.peer.response.guarded_exec_target.config_revision = 99
        self.assertEqual(target.precondition.main_process_instance_id,
                         self.skeleton.main_process_instance_id)
        self.assertEqual(target.config.config_revision, 2)

    def test_missing_old_or_mixed_owner_never_falls_back(self):
        original = copy(self.peer.response)
        for change in ("absent", "legacy", "capability", "tuple", "effect", "unknown"):
            self.peer.response = copy(original)
            config = self.peer.response.guarded_exec_target
            if change == "absent":
                self.peer.response.ClearField("guarded_exec_target")
            elif change == "legacy":
                self.peer.response.status.state = 1
            elif change == "capability":
                config.supports_guarded_exec_network = False
            elif change == "tuple":
                config.config_revision += 1
            elif change == "effect":
                changed = copy(self.skeleton)
                changed.timeout_seconds = 1
                config.guarded_exec_target_precondition = changed.SerializeToString(deterministic=True)
            else:
                self.peer.response.MergeFromString(b"\xf0\xff\xff\xff\x0f\x01")
            with self.subTest(change=change), self.assertRaises(SandboxError):
                self.capture()
        self.assertEqual(len(self.peer.requests), 6)
        self.assertTrue(all(value.cancelled for value in self.peer.calls))

    def test_same_name_sandbox_replacement_cannot_change_retained_identity(self):
        with self.assertRaises(SandboxError):
            self.capture(sandbox_id="30000000-0000-4000-8000-000000000099")
        self.assertEqual(len(self.peer.calls), 1)
        self.assertTrue(self.peer.calls[0].cancelled)

    def test_original_budget_gates_before_send_and_after_actual_read(self):
        with self.assertRaises(SandboxError):
            self.capture(remaining_seconds=lambda: 0)
        self.assertFalse(self.peer.calls)
        def revoke():
            self.mono = time.monotonic() - 1
        with self.assertRaises(SandboxError):
            self.capture(before_send=revoke)
        self.assertFalse(self.peer.calls)
        self.mono = time.monotonic() + 10
        self.peer.after_read = revoke
        with self.assertRaises(SandboxError):
            self.capture()
        self.assertEqual(len(self.peer.calls), 1)
        self.assertTrue(self.peer.calls[0].cancelled)

    def test_observer_failure_cancels_same_read_and_constructor_cannot_take_dict(self):
        def fail(call):
            self.handles.append(call)
            raise RuntimeError("inert observer refusal")
        with self.assertRaises(RuntimeError):
            self.capture(observe_call=fail)
        self.assertEqual(self.handles, self.peer.calls)
        self.assertTrue(self.handles[0].cancelled)
        with self.assertRaises(TypeError):
            GuardedExecTarget(**{"sandbox": "not-an-issued-capture"})

    def test_noncanonical_skeleton_and_expired_capture_refuse(self):
        config = self.peer.response.guarded_exec_target
        config.guarded_exec_target_precondition += b"\x20\x01"  # Duplicate known field4.
        with self.assertRaises(SandboxError):
            self.capture()
        config.guarded_exec_target_precondition = self.skeleton.SerializeToString(deterministic=True)
        target = self.capture()
        self.mono = time.monotonic() - 1
        with self.assertRaises(SandboxError):
            _ = target.precondition

    def observe(self, **changes):
        values = dict(sandbox_id=self.skeleton.sandbox_id, workspace="default",
            deadline_unix_millis=self.deadline, remaining_seconds=self.remaining,
            before_send=self.gate, observe_call=self.handles.append)
        values.update(changes)
        return self.client.observe_guarded_exec_target("fixture", **values)

    def test_initial_observation_needs_no_future_fence_or_input(self):
        del self.fence, self.stdin
        observed = self.observe()
        self.assertIs(type(observed), GuardedExecTargetObservation)
        self.assertIs(observed.client, self.client)
        self.assertEqual(observed.sandbox, "fixture")
        self.assertEqual(observed.workspace, "default")
        self.assertEqual(observed.sandbox_id, self.skeleton.sandbox_id)
        self.assertEqual(observed.owner_session_id, self.session)
        expected = observed.observed_precondition
        self.assertEqual(expected, self.skeleton)
        self.assertFalse(expected.timeout_seconds or expected.deadline_unix_millis
                         or expected.stdin_sha256 or expected.standalone_process)
        for name in ("request_id", "stdin", "precondition"):
            self.assertFalse(hasattr(observed, name))
        self.assertEqual(len(self.peer.requests), 1)
        request = self.peer.requests[0]
        self.assertEqual(request.receipt_id, "guarded-exec-target-v1")
        self.assertTrue(request.guarded_exec_target)
        self.assertFalse(request.provider or request.guarded_exec_request_id)
        self.assertEqual(self.handles, self.peer.calls)
        self.assertTrue(all(call.cancelled for call in self.handles))
        self.assertEqual(self.gates, ["original-owner"])
        expected.process_instance_id = self.session
        self.peer.response.guarded_exec_target.config_revision += 1
        self.assertEqual(observed.observed_precondition, self.skeleton)
        self.assertEqual(observed.config.config_revision, 2)
        with self.assertRaises(AttributeError):
            observed._sandbox_id = self.session
        with self.assertRaises(TypeError):
            GuardedExecTargetObservation(**{"sandbox": "not-an-issued-read"})

    def test_observation_refuses_replacement_old_peer_and_expired_owner(self):
        with self.assertRaises(SandboxError):
            self.observe(sandbox_id="30000000-0000-4000-8000-000000000099")
        original = copy(self.peer.response)
        self.peer.response.ClearField("guarded_exec_target")
        with self.assertRaises(SandboxError):
            self.observe()
        self.peer.response = original
        def expire():
            self.mono = time.monotonic() - 1
        self.peer.after_read = expire
        with self.assertRaises(SandboxError):
            self.observe()
        self.assertEqual(len(self.peer.calls), 3)
        self.assertTrue(all(call.cancelled for call in self.peer.calls))
        with self.assertRaises(SandboxError):
            self.observe()
        self.assertEqual(len(self.peer.calls), 3)  # Expired before another read.

    def test_later_body_capture_does_not_upgrade_initial_observation(self):
        observed = self.observe()
        target = self.capture()
        self.assertIs(type(target), GuardedExecTarget)
        self.assertEqual(target.request_id, self.fence)
        self.assertIs(target.stdin, self.stdin)
        self.assertEqual(target.precondition.stdin_sha256,
                         hashlib.sha256(self.stdin).hexdigest())
        self.assertEqual(observed.observed_precondition, self.skeleton)
        self.assertFalse(hasattr(observed, "precondition"))
        self.assertEqual(len(self.peer.calls), 2)  # Later BODY performs a fresh read.
        self.mono = time.monotonic() - 1
        for get in (lambda: observed.observed_precondition, lambda: target.precondition):
            with self.assertRaises(SandboxError):
                get()
