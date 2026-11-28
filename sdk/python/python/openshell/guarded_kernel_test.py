# SPDX-License-Identifier: Apache-2.0
"""AUTHORED UNRUN retained-kernel wire DATA cases, not native qualification.

The inherited fixture supplies inert TLS/RPC and synthetic protobuf audit data.
No kernel probe, real SVID/owner, process or current-normal admission is created.
"""
import time
import unittest

from openshell._proto import sandbox_pb2 as sb
from openshell.guarded_target import GuardedExecKernelObservation
from openshell.guarded_target_test import GuardedTargetTest
from openshell.sandbox import SandboxError


class GuardedKernelObservationTest(unittest.TestCase):
    remaining = GuardedTargetTest.remaining
    gate = GuardedTargetTest.gate

    def setUp(self):
        GuardedTargetTest.setUp(self)
        self.retained = self.peer.response.guarded_exec_target.guarded_kernel_confirmation
        self.retained.scope = 1
        self.retained.boundary_generation = "inert-original-confirm-generation"
        self.retained.boundary_session_id = self.skeleton.process_instance_id
        audit = self.retained.audit
        for name in ("inheritable", "permitted", "effective", "bounding", "ambient"):
            setattr(audit.capabilities, name, 0)
        audit.no_new_privileges = True
        audit.sandbox_dumpable = False
        audit.child_dumpable = True
        audit.core_limit_zero = True
        audit.native_architecture = "aarch64"
        audit.kernel_release = "inert-retained-kernel-data"
        for name in ("new_listener", "notification_round_trip", "id_validation", "addfd_send",
                     "retained_socket_operation", "proc_fd_identity", "task_memory_read",
                     "task_memory_write", "cancellation"):
            setattr(audit.seccomp, name, True)
        audit.seccomp.task_memory_writes_disabled = False
        audit.landlock_abi = 3
        for name in ("landlock_allow_deny", "udp_dns_round_trip", "tcp_dns_round_trip",
                     "tcp_allow_round_trip", "tcp_deny_round_trip"):
            setattr(audit, name, True)

    def observe(self, **changes):
        values = dict(sandbox_id=self.skeleton.sandbox_id, workspace="default",
            deadline_unix_millis=self.deadline, remaining_seconds=self.remaining,
            before_send=self.gate, observe_call=self.handles.append,
            require_kernel_confirmation=True)
        values.update(changes)
        return self.client.observe_guarded_exec_target("fixture", **values)

    def test_explicit_kernel_selector_and_exact_typed_retained_values(self):
        observed = self.observe()
        kernel = observed.kernel_observation
        self.assertIs(type(kernel), GuardedExecKernelObservation)
        self.assertEqual(self.peer.requests[0].receipt_id, "guarded-exec-target-kernel-v1")
        self.assertTrue(self.peer.requests[0].guarded_exec_target)
        self.assertEqual(kernel.boundary_session_id, self.skeleton.process_instance_id)
        self.assertEqual(kernel.owner_session_id, observed.owner_session_id)
        self.assertEqual(kernel.boundary_generation, self.retained.boundary_generation)
        self.assertEqual(kernel.scope, "backend-validated-confirm")
        self.assertEqual(kernel.audit.capabilities.effective, 0)
        self.assertIs(kernel.audit.sandbox_dumpable, False)
        self.assertIs(kernel.audit.seccomp.task_memory_writes_disabled, False)
        self.assertIs(type(kernel.config), sb.GetSandboxConfigResponse)
        self.assertEqual(kernel.observed_precondition, observed.observed_precondition)
        self.assertFalse(kernel.observed_precondition.stdin_sha256)
        self.assertEqual(len(self.handles), 1)

    def test_missing_and_unconfirmed_kernel_refuse(self):
        self.retained.scope = 0
        with self.assertRaises(SandboxError):
            self.observe()
        self.peer.response.guarded_exec_target.ClearField("guarded_kernel_confirmation")
        with self.assertRaises(SandboxError):
            self.observe()

    def test_foreign_confirm_runtime_refuses(self):
        self.retained.boundary_session_id = "30000000-0000-4000-8000-000000000099"
        with self.assertRaises(SandboxError):
            self.observe()

    def test_measured_zero_and_false_require_explicit_presence(self):
        self.retained.audit.capabilities.ClearField("effective")
        with self.assertRaises(SandboxError):
            self.observe()
        self.retained.audit.capabilities.effective = 0
        self.retained.audit.ClearField("sandbox_dumpable")
        with self.assertRaises(SandboxError):
            self.observe()

    def test_unknown_kernel_fields_refuse(self):
        self.retained.MergeFromString(b"\x98\x06\x01")
        with self.assertRaises(SandboxError):
            self.observe()

    def test_original_read_snapshot_is_detached_and_cap_is_not_renewed(self):
        observed = self.observe()
        kernel = observed.kernel_observation
        original = kernel.audit.kernel_release
        self.retained.audit.kernel_release = "foreign-later-data"
        copied = kernel.config
        copied.guarded_kernel_confirmation.audit.kernel_release = "changed-copy"
        self.assertEqual(kernel.audit.kernel_release, original)
        self.mono = time.monotonic() - 1
        with self.assertRaises(SandboxError):
            _ = kernel.audit

    def test_default_read_keeps_legacy_shape_and_missing_kernel_is_not_ready(self):
        self.peer.response.guarded_exec_target.ClearField("guarded_kernel_confirmation")
        observed = self.observe(require_kernel_confirmation=False)
        self.assertEqual(self.peer.requests[0].receipt_id, "guarded-exec-target-v1")
        self.assertEqual(observed.observed_precondition, self.skeleton)
        with self.assertRaises(SandboxError):
            _ = observed.kernel_observation

    def test_existing_body_capture_does_not_select_kernel_or_renew_original_input(self):
        self.peer.response.guarded_exec_target.ClearField("guarded_kernel_confirmation")
        captured = GuardedTargetTest.capture(self)
        self.assertEqual(self.peer.requests[0].receipt_id, "guarded-exec-target-v1")
        self.assertIs(captured.stdin, self.stdin)
        self.assertEqual(captured.request_id, self.fence)
        self.assertEqual(captured.precondition.deadline_unix_millis, self.deadline)

    def test_non_boolean_selector_refuses_before_read(self):
        with self.assertRaises(SandboxError):
            self.observe(require_kernel_confirmation=1)
        self.assertEqual(self.peer.requests, [])


if __name__ == "__main__":
    unittest.main()
