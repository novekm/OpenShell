"""UNRUN pure SDK profile/collector DATA cases, never native process proof.

Generated frames below exercise the genuine SDK decoder only. They establish
no kernel PID, permission, terminal/EOF disposal, installed cohort or signed32
resource grant. Those require Root's original real target/Call/owner qualifiers.
"""
import unittest

from openshell._proto import openshell_pb2 as pb
from openshell.guarded_provider_union import (
    static_litellm_bearer_profile, static_model_bearer_profile,
    StaticLitellmBearerPublisher,
)
from openshell.provider_bootstrap import profile_sha256
from openshell.sandbox import SandboxClient, SandboxError


class FrameData:
    def __init__(self, frames):
        self.frames = frames
        self.cancel_attempts = 0

    def __iter__(self):
        return iter(self.frames)

    def cancel(self):
        self.cancel_attempts += 1
        return False  # NEVER terminal/physical cleanup evidence.


def stdout(data):
    return pb.ExecSandboxEvent(stdout=pb.ExecSandboxStdout(data=data))


def terminal():
    return pb.ExecSandboxEvent(exit=pb.ExecSandboxExit(exit_code=0))


class LitellmProviderDataCases(unittest.TestCase):
    def test_fixed_litellm_profile_is_not_NIM_or_dynamic_grant(self):
        profile, pin = static_litellm_bearer_profile(profile_id="unit-litellm")
        self.assertEqual(pin, profile_sha256(profile))
        credential = profile.credentials[0]
        self.assertEqual(list(credential.env_vars), ["LITELLM_API_KEY"])
        self.assertEqual(credential.auth_style, "headerless_static_bearer")
        self.assertFalse(credential.HasField("token_grant"))
        self.assertFalse(credential.HasField("refresh"))
        self.assertFalse(profile.endpoints)
        old, _ = static_model_bearer_profile(profile_id="unit-nim", env_key="NVIDIA_API_KEY")
        self.assertEqual(old.credentials[0].auth_style, "bearer")
        self.assertEqual(list(old.credentials[0].env_vars), ["NVIDIA_API_KEY"])

    def test_litellm_profile_validation_refuses_wrong_key_grant_or_header(self):
        # Only profile-shape DATA. No publisher constructor/current-owner/ACK
        # or RPC is faked; the real explicit installation remains mandatory.
        profile, pin = static_litellm_bearer_profile(profile_id="unit-litellm")
        validator = object.__new__(StaticLitellmBearerPublisher)
        validator._key, validator._pin = "LITELLM_API_KEY", pin
        validator._validate_profile(profile)
        for field, value in (("auth_style", "bearer"), ("header_name", "x-key")):
            changed = pb.ProviderProfile.FromString(profile.SerializeToString())
            setattr(changed.credentials[0], field, value)
            validator._pin = profile_sha256(changed)
            with self.assertRaisesRegex(SandboxError, "one exact static bearer credential"):
                validator._validate_profile(changed)
        wrong = pb.ProviderProfile.FromString(profile.SerializeToString())
        wrong.credentials[0].env_vars[:] = ["NVIDIA_API_KEY"]
        validator._pin = profile_sha256(wrong)
        with self.assertRaisesRegex(SandboxError, "one exact static bearer credential"):
            validator._validate_profile(wrong)
        grant = pb.ProviderProfile.FromString(profile.SerializeToString())
        grant.credentials[0].token_grant.SetInParent()
        validator._pin = profile_sha256(grant)
        with self.assertRaisesRegex(SandboxError, "one exact static bearer credential"):
            validator._validate_profile(grant)

    def test_collector32_accepts_full_boundary_only_as_frame_DATA(self):
        client = object.__new__(SandboxClient)
        block = b"x" * (16 << 20)
        call = FrameData([stdout(block), stdout(block), terminal()])
        events = list(client._exec_events(call, guarded=True, stdout_limit_bytes=32 << 20))
        self.assertEqual(len(events[-1].stdout.encode()), 32 << 20)
        self.assertEqual(call.cancel_attempts, 1)
        self.assertFalse(hasattr(events[-1], "physical_terminal"))

    def test_collector_over32_refuses_and_legacy16_is_unchanged(self):
        client = object.__new__(SandboxClient)
        block = b"x" * (16 << 20)
        over32 = FrameData([stdout(block), stdout(block), stdout(b"x"), terminal()])
        with self.assertRaisesRegex(SandboxError, "overflow"):
            list(client._exec_events(over32, guarded=True, stdout_limit_bytes=32 << 20))
        self.assertEqual(over32.cancel_attempts, 1)
        legacy = FrameData([stdout(block), stdout(b"x"), terminal()])
        with self.assertRaisesRegex(SandboxError, "overflow"):
            list(client._exec_events(legacy, guarded=True))
        self.assertEqual(legacy.cancel_attempts, 1)

    def test_collector32_missing_terminal_and_postterminal_data_remain_unknown(self):
        client = object.__new__(SandboxClient)
        for frames in ([stdout(b"data")], [terminal(), stdout(b"late")]):
            call = FrameData(frames)
            with self.assertRaises(SandboxError):
                list(client._exec_events(call, guarded=True, stdout_limit_bytes=32 << 20))
            self.assertEqual(call.cancel_attempts, 1)

    def test_invalid_output_selector_refuses_before_any_client_or_RPC_access(self):
        client = object.__new__(SandboxClient)
        for value in (True, 0, 17 << 20, 33 << 20):
            with self.assertRaisesRegex(SandboxError, "fixed16MiB"):
                list(client.exec_guarded_stream("unallocated-data", ["unused-data"],
                    workspace="data", request_id="not-authority", precondition=object(),
                    stdin=b"", stdout_limit_bytes=value))
