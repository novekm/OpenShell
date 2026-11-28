# SPDX-License-Identifier: Apache-2.0
"""AUTHORED UNRUN model-only observer cases; generated RPC DATA, no effects.

The signer owner comes from the existing real ProviderBootstrap constructor
and its controlled explicit Create ACK fixture. No owner or Bootstrap fields
are fabricated. The generated response's policy, expiry and refresh epoch are
inert correspondence fixtures, not an actual signer, guard or admission.
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from openshell import provider_bootstrap_test as signing_fixtures
from openshell._proto import openshell_pb2 as pb
from openshell.guarded_provider_union import (
    GuardedProviderUnionObservation,
    GuardedSigningModelBinding,
    observe_guarded_model_providers,
    observe_guarded_provider_union,
)
from openshell.provider_bootstrap import ProviderBootstrapError
from openshell.sandbox import SandboxClient, SandboxError, TlsConfig


def _copy(value):
    return type(value).FromString(value.SerializeToString(deterministic=True))


def _unknown(value):
    # Ordinary generated-message unknown-field negative, not a new schema.
    changed = _copy(value)
    changed.MergeFromString(b"\xf0\xff\xff\xff\x0f\x01")
    return changed


class _Channel:
    def close(self):
        pass


class _ReadFuture:
    def __init__(self, peer):
        self.peer, self.cancelled = peer, False

    def result(self, timeout):
        assert timeout > 0
        response = _copy(self.peer.config)
        self.peer.after_read()
        return response

    def cancel(self):
        self.cancelled = True


class _ReadRpc:
    def __init__(self, peer):
        self.peer = peer

    def future(self, request, timeout):
        assert timeout > 0
        assert type(request) is pb.GetSandboxConfigRequest
        self.peer.requests.append(_copy(request))
        call = _ReadFuture(self.peer)
        self.peer.calls.append(call)
        return call


class _ReadPeer:
    def __init__(self):
        self.config, self.requests, self.calls = None, [], []
        self.after_read = lambda: None
        self.GetSandboxConfig = _ReadRpc(self)


class GuardedModelProvidersTest(unittest.TestCase):
    def setUp(self):
        self.signer_fixture = signing_fixtures.ProviderBootstrapTest()
        self.signer_fixture.setUp()
        self.addCleanup(self.signer_fixture.doCleanups)
        self.bootstrap = self.signer_fixture.make()
        self.addCleanup(self.bootstrap.close)
        self.owner = self.bootstrap.install("fixture-bidi-signer", import_profile=True)
        self.signer_calls_before_read = len(self.signer_fixture.stub.calls)
        self.signer_writes_before_read = self.signer_fixture.stub.writes
        self.peer = _ReadPeer()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        material = Path(directory.name) / "inert-explicit-test-material"
        material.write_bytes(b"INERT_TEST_MATERIAL_NOT_TLS_CREDENTIALS")
        channel = _Channel()
        with patch("openshell.sandbox.grpc.ssl_channel_credentials", return_value=object()), \
             patch("openshell.sandbox.grpc.secure_channel", return_value=channel), \
             patch("openshell.sandbox._error_mapping_channel", side_effect=lambda value: value), \
             patch("openshell.sandbox.openshell_pb2_grpc.OpenShellStub", return_value=self.peer):
            self.client = SandboxClient("gateway.example:8080",
                tls=TlsConfig(material, material, material), rpc_retries=False)
        self.addCleanup(self.client.close)
        self.deadline = time.time_ns() // 1_000_000 + 10_000
        self.monotonic_deadline = time.monotonic() + 10
        self.precondition = pb.ExecSandboxPrecondition(
            sandbox_id="30000000-0000-4000-8000-000000000001",
            main_process_instance_id="30000000-0000-4000-8000-000000000002",
            configuration_instance_id="30000000-0000-4000-8000-000000000003",
            provider_attachment_epoch="30000000-0000-4000-8000-000000000004",
            process_instance_id="30000000-0000-4000-8000-000000000005",
            policy_version=1, policy_hash="a" * 64, config_revision=2,
            provider_env_revision=3, standalone_process=True, timeout_seconds=10,
            deadline_unix_millis=self.deadline, stdin_sha256="b" * 64)
        endpoint = ("bedrock-runtime.us-east-1.amazonaws.com", 443,
                    "/model/amazon.nova-2-sonic-v1:0/invoke-with-bidirectional-stream")
        self.binding = GuardedSigningModelBinding(self.bootstrap, self.owner, (endpoint,))
        self.config = pb.GetSandboxConfigResponse(
            workspace="default", supports_guarded_provider_credential_observation=True,
            supports_guarded_exec=True, supports_guarded_exec_network=True,
            configuration_admitted=True, version=1, policy_hash="a" * 64,
            config_revision=2, provider_env_revision=3,
            configuration_instance_id=self.precondition.configuration_instance_id,
            provider_attachment_epoch=self.precondition.provider_attachment_epoch)
        census = self.config.guarded_provider_credential_observation
        census.provider_env_revision = self.precondition.provider_env_revision
        census.provider_attachment_epoch = self.precondition.provider_attachment_epoch
        profile = _copy(self.signer_fixture.profile)
        profile.resource_version, profile.scope, profile.source = 3, "workspace", "user"
        epoch = "40000000-0000-4000-8000-000000000001"
        for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            row = census.bindings.add(provider=self.owner.name, provider_id=self.owner.provider_id,
                resource_version=self.owner.resource_version, provider_type=profile.id,
                profile_workspace="default", profile_resource_version=profile.resource_version,
                env_key=key, provider_config_sha256=self.owner.config_sha256,
                refresh_authorization_epoch=epoch,
                profile_proto=profile.SerializeToString(deterministic=True))
            row.expiration_time.FromMilliseconds(self.deadline + 2_000)
            row.endpoints.add(host=endpoint[0], port=443, path=endpoint[2])
        point = self.config.policy.network_policies["fixture-bedrock"].endpoints.add(
            host=endpoint[0], port=443, path=endpoint[2], require_guarded_exec=True,
            provider_credentialed=True)
        point.credential_binding.provider = self.owner.name
        self.peer.config = self.config

    def remaining(self):
        # One setup-captured monotonic anchor, never a new TTL per check.
        return self.monotonic_deadline - time.monotonic()

    def read(self, **changes):
        values = dict(workspace="default", precondition=self.precondition,
            static_models=(), signing_models=(self.binding,),
            deadline_unix_millis=self.deadline, remaining_seconds=self.remaining)
        values.update(changes)
        return observe_guarded_model_providers(self.client, "fixture-bidi", **values)

    def test_mixed_api_still_refuses_empty_mcp_before_rpc(self):
        with self.assertRaises(SandboxError):
            observe_guarded_provider_union(self.client, "fixture-bidi", workspace="default",
                precondition=self.precondition, mcp_bindings=(), static_models=(),
                signing_models=(self.binding,), deadline_unix_millis=self.deadline,
                remaining_seconds=self.remaining)
        self.assertFalse(self.peer.calls)

    def test_real_owned_signer_only_reads_once_and_retains_actual_future(self):
        calls, dispatched = [], []
        def on_owner(operation):
            dispatched.append(operation)
            return operation()
        result = self.read(observe_call=calls.append, call_on_owner=on_owner)
        self.assertIs(type(result), GuardedProviderUnionObservation)
        self.assertEqual(result.config_bytes, self.config.SerializeToString(deterministic=True))
        self.assertEqual(result.precondition_bytes,
                         self.precondition.SerializeToString(deterministic=True))
        self.assertEqual(len(self.peer.requests), 1)
        self.assertEqual(calls, self.peer.calls)
        self.assertTrue(calls[0].cancelled, "the same raw SDK read handle receives final cancel; no helper settlement claim")
        self.assertEqual(len(dispatched), 2, "SDK custody runs before and after the same read")
        self.assertEqual(len(self.signer_fixture.stub.calls), self.signer_calls_before_read,
                         "no ordinary Bootstrap.current or signer RPC in the BODY read")
        self.assertEqual(self.signer_fixture.stub.writes, self.signer_writes_before_read)
        detached = pb.GetSandboxConfigResponse.FromString(result.config_bytes)
        self.config.policy_hash = "c" * 64
        self.assertEqual(detached.policy_hash, "a" * 64)

    def test_model_entrypoint_has_no_mcp_argument_and_rejects_untyped_or_wrong_roles(self):
        with self.assertRaises(TypeError):
            self.read(mcp_bindings=())
        for fields in (dict(signing_models=()), dict(signing_models=[self.binding]),
                       dict(static_models=(self.binding,), signing_models=()),
                       dict(signing_models=(object(),))):
            with self.subTest(fields=fields), self.assertRaises(SandboxError):
                self.read(**fields)
        self.assertFalse(self.peer.calls)

    def test_owner_dispatch_must_execute_and_retain_the_actual_sdk_operation(self):
        with self.assertRaises(SandboxError):
            self.read(call_on_owner=lambda operation: ((), {}))
        dispatched = []
        def copied_result(operation):
            value = operation()
            dispatched.append(value)
            return value[0], dict(value[1])
        with self.assertRaises(SandboxError):
            self.read(call_on_owner=copied_result)
        self.assertEqual(len(dispatched), 1)
        self.assertFalse(self.peer.calls, "substituted custody must refuse before the native read")

    def test_partial_extra_old_support_unknown_and_wrong_routes_refuse(self):
        for change in ("missing", "extra", "unsupported", "unknown", "route"):
            with self.subTest(change=change):
                value = _copy(self.config)
                rows = value.guarded_provider_credential_observation.bindings
                if change == "missing":
                    del rows[-1]
                elif change == "extra":
                    rows.add().CopyFrom(rows[0])
                elif change == "unsupported":
                    value.supports_guarded_provider_credential_observation = False
                elif change == "unknown":
                    value = _unknown(value)
                else:
                    value.policy.network_policies["fixture-bedrock"].endpoints[0].path = "/foreign"
                self.peer.config = value
                with self.assertRaises(SandboxError):
                    self.read()
        self.assertEqual(self.signer_fixture.stub.writes, self.signer_writes_before_read)

    def test_original_precondition_and_protected_owner_are_rechecked_after_rpc(self):
        raw = self.precondition.SerializeToString(deterministic=True)
        self.peer.after_read = lambda: setattr(self.precondition, "stdin_sha256", "c" * 64)
        with self.assertRaises(SandboxError):
            self.read()
        self.precondition.CopyFrom(pb.ExecSandboxPrecondition.FromString(raw))
        self.peer.after_read = lambda: setattr(self.signer_fixture, "revoked", True)
        with self.assertRaises(ProviderBootstrapError):
            self.read()
        self.assertEqual(self.signer_fixture.stub.writes, self.signer_writes_before_read)
