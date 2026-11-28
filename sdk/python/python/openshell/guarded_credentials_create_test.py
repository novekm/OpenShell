# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""AUTHORED UNRUN: actual SDK Create/transport, generated-proto mocked wire.

The fixture uses the genuine SandboxClient and EndpointlessCredentialPublisher
constructors. Only the gRPC channel/stub boundary and inert TLS input are mocked.
No real TLS, C operator/grant/secure store, gateway, credential or resource effect
is qualified. The normal matching generated modules/runtime are prerequisites.
"""

from __future__ import annotations

import pathlib
import tempfile
import unittest
from unittest.mock import patch

import grpc

from openshell._proto import datamodel_pb2 as dm
from openshell._proto import openshell_pb2 as pb
from openshell.guarded_credentials import (
    EndpointlessCredentialPublisher,
    mcp_bearer_profile,
)
from openshell.sandbox import SandboxClient, SandboxError, TlsConfig

REQUEST = "10000000-0000-4000-8000-000000000001"
PROVIDER = "10000000-0000-4000-8000-000000000002"


class _Clock:
    def __init__(self):
        self.wall_ms, self.mono = 1_800_000_000_000, 100.0
        self.deadline, self.original_mono = self.wall_ms + 5000, self.mono + 5.0
        self.observations = []

    def time_ns(self):
        return self.wall_ms * 1_000_000

    def remaining(self):
        value = min((self.deadline - self.wall_ms) / 1000, self.original_mono - self.mono)
        self.observations.append(value)
        return value  # Same captured cap on every call, never now+5.

    def advance(self, *, monotonic, wall_ms):
        self.mono += monotonic
        self.wall_ms += wall_ms


class _Future:
    def __init__(self, peer, method, request, response):
        self.peer, self.method, self.request, self.response = peer, method, request, response
        self.cancelled, self.result_timeouts = False, []

    def result(self, timeout):
        self.result_timeouts.append(timeout)
        self.peer.after_wait.get(self.method, lambda: None)()
        if self.method == "CreateProvider" and self.peer.failure == "cancel":
            raise grpc.FutureCancelledError()
        if self.method == "CreateProvider" and self.peer.failure == "timeout":
            raise grpc.FutureTimeoutError()
        return self.response

    def cancel(self):
        self.cancelled = True  # Signal observed; not physical settlement evidence.


class _Unary:
    def __init__(self, peer, method):
        self.peer, self.method = peer, method

    def __call__(self, *_args, **_kwargs):
        raise AssertionError("Create must use the real checked SDK future path")

    def future(self, request, timeout):
        self.peer.calls.append(self.method)
        self.peer.send_timeouts.append(timeout)
        if self.method == "ListProviderProfiles":
            response = pb.ListProviderProfilesResponse(
                supports_guarded_provider_credentials=self.peer.support)
        elif self.method == "GetProviderProfile":
            response = pb.GetProviderProfileResponse(profile=self.peer.profile)
        else:
            response = pb.CreateProviderResponse(provider=dm.Provider(
                metadata=dm.ObjectMeta(id=PROVIDER, name=request.provider.metadata.name,
                    workspace=self.peer.ack_workspace, resource_version=1),
                type=self.peer.profile.id, profile_workspace="fixture"))
        call = _Future(self.peer, self.method, request, response)
        self.peer.futures.append(call)
        return call


class _Peer:
    def __init__(self, profile):
        self.profile = pb.ProviderProfile.FromString(profile.SerializeToString())
        self.profile.scope, self.profile.resource_version = "workspace", 3
        self.support, self.failure, self.ack_workspace = True, None, "fixture"
        self.calls, self.futures, self.send_timeouts = [], [], []
        self.after_wait = {}
        for method in ("ListProviderProfiles", "GetProviderProfile", "CreateProvider"):
            setattr(self, method, _Unary(self, method))


class CredentialCreateHooksTest(unittest.TestCase):
    def _fixture(self):
        profile, pin = mcp_bearer_profile(profile_id="mcp-fixture", env_key="MCP_FIXTURE_TOKEN")
        peer, clock = _Peer(profile), _Clock()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        material = pathlib.Path(directory.name) / "inert-test-only"
        material.write_bytes(b"inert-not-TLS-material")
        raw, mapped = object(), object()
        with patch("openshell.sandbox.grpc.ssl_channel_credentials", return_value=object()), \
             patch("openshell.sandbox.grpc.secure_channel", return_value=raw) as channel, \
             patch("openshell.sandbox.grpc.intercept_channel", return_value=raw), \
             patch("openshell.sandbox._error_mapping_channel", return_value=mapped), \
             patch("openshell.sandbox.openshell_pb2_grpc.OpenShellStub",
                   side_effect=lambda value: peer if value is raw else object()):
            client = SandboxClient("fixture.invalid:443", tls=TlsConfig(material, material, material),
                                   rpc_retries=False)
        self.assertEqual(channel.call_args.kwargs["options"], (("grpc.enable_retries", 0),))
        owned, current = [], {"valid": True}

        def installation_current():
            if not current["valid"]:
                raise SandboxError("controlled original installation retired")

        def record(value):
            owned.append(value)  # SAME actual SDK source-issued Create ACK.

        def require_owned(value):
            if not any(row is value for row in owned):
                raise SandboxError("controlled original Create custody differs")

        publisher = EndpointlessCredentialPublisher(client=client, workspace="fixture",
            installation_id="controlled-explicit-installation", profile=profile, profile_pin=pin,
            env_key="MCP_FIXTURE_TOKEN", require_installation_current=installation_current,
            record_created=record, require_owned=require_owned,
            connection_identity="controlled-existing-connection")
        arguments = dict(secret_value="inert-fixture-value", expiration_unix_millis=clock.wall_ms + 60000,
                         request_id=REQUEST, deadline_unix_millis=clock.deadline)
        return publisher, client, peer, clock, owned, current, arguments

    def test_same_hooks_and_original_cap_reach_each_actual_wire_boundary(self):
        publisher, client, peer, clock, owned, _current, arguments = self._fixture()
        before, observed = [], []

        def guard():
            before.append(tuple(peer.calls))

        remaining = clock.remaining
        with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns), \
             patch.object(client, "_guarded_read", wraps=client._guarded_read) as transport:
            ownership = publisher.create("fixture", **arguments, before_send=guard,
                remaining_seconds=remaining, observe_call=observed.append)
        self.assertEqual(before, [(), ("ListProviderProfiles",),
                                  ("ListProviderProfiles", "GetProviderProfile")])
        self.assertEqual(peer.calls, ["ListProviderProfiles", "GetProviderProfile", "CreateProvider"])
        self.assertEqual(observed, peer.futures)
        self.assertTrue(all(future.cancelled for future in peer.futures))
        self.assertTrue(all(call.kwargs["before_send"] is guard
                            and call.kwargs["remaining_seconds"] is remaining
                            and call.kwargs["deadline_unix_millis"] == clock.deadline
                            for call in transport.call_args_list))
        self.assertIs(owned[0], ownership)
        self.assertEqual(publisher.current_publication(ownership).provider_id, PROVIDER)
        self.assertIsNone(publisher.pending_outcome())
        self.assertFalse(peer.futures[-1].request.provider.credentials)

    def test_stale_final_source_guard_sends_zero_create_and_keeps_conservative_unknown(self):
        publisher, _client, peer, clock, owned, _current, arguments = self._fixture()

        def guard():
            if len(peer.calls) == 2:
                raise SandboxError("controlled original stored token changed at final gate")

        with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns):
            with self.assertRaises(SandboxError):
                publisher.create("fixture", **arguments, before_send=guard,
                                 remaining_seconds=clock.remaining)
        self.assertEqual(peer.calls, ["ListProviderProfiles", "GetProviderProfile"])
        self.assertFalse(owned)
        self.assertEqual(publisher.pending_outcome(), ("CreateProvider", REQUEST, "unknown"))

    def test_expired_original_cap_and_foreign_custody_refuse_before_any_send(self):
        for foreign in (False, True):
            with self.subTest(foreign=foreign):
                publisher, _client, peer, clock, owned, current, arguments = self._fixture()
                if foreign:
                    current["valid"] = False
                else:
                    clock.advance(monotonic=6, wall_ms=-60000)
                with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns):
                    with self.assertRaises(SandboxError):
                        publisher.create("fixture", **arguments, before_send=lambda: None,
                                         remaining_seconds=clock.remaining)
                self.assertEqual(peer.calls, [])
                self.assertFalse(owned)
                self.assertIsNone(publisher.pending_outcome())

    def test_preflight_wait_and_backward_wall_clock_cannot_renew_monotonic_cap(self):
        publisher, _client, peer, clock, owned, _current, arguments = self._fixture()
        peer.after_wait["ListProviderProfiles"] = lambda: clock.advance(monotonic=6, wall_ms=-60000)
        with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns):
            with self.assertRaises(SandboxError):
                publisher.create("fixture", **arguments, before_send=lambda: None,
                                 remaining_seconds=clock.remaining)
        self.assertEqual(peer.calls, ["ListProviderProfiles"])
        self.assertTrue(peer.futures[0].cancelled)
        self.assertTrue(any(value <= 0 for value in clock.observations))
        self.assertFalse(owned)
        self.assertIsNone(publisher.pending_outcome())

    def test_successive_preflight_waits_reduce_same_create_budget(self):
        publisher, _client, peer, clock, _owned, _current, arguments = self._fixture()
        peer.after_wait = {method: lambda: clock.advance(monotonic=1, wall_ms=1000)
                           for method in ("ListProviderProfiles", "GetProviderProfile")}
        with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns):
            publisher.create("fixture", **arguments, before_send=lambda: None,
                             remaining_seconds=clock.remaining)
        self.assertEqual(peer.send_timeouts, [5.0, 4.0, 3.0])
        self.assertEqual([call.result_timeouts for call in peer.futures], [[5.0], [4.0], [3.0]])

    def test_async_or_nonvoid_hook_is_refused_not_dropped(self):
        for asynchronous in (False, True):
            with self.subTest(asynchronous=asynchronous):
                publisher, _client, peer, clock, owned, _current, arguments = self._fixture()
                coroutines = []

                async def asynchronous_check():
                    return None

                def guard():
                    if not asynchronous:
                        return False
                    value = asynchronous_check()
                    coroutines.append(value)
                    return value

                with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns):
                    with self.assertRaises(SandboxError):
                        publisher.create("fixture", **arguments, before_send=guard,
                                         remaining_seconds=clock.remaining)
                self.assertEqual(peer.calls, [])
                self.assertTrue(all(value.cr_frame is None for value in coroutines))
                self.assertFalse(owned)

    def test_omitted_hooks_keep_legacy_create_defaults(self):
        publisher, client, peer, clock, owned, _current, arguments = self._fixture()
        with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns), \
             patch.object(client, "_guarded_read", wraps=client._guarded_read) as transport:
            result = publisher.create("fixture", **arguments)
        self.assertIs(result, owned[0])
        self.assertEqual(len(peer.calls), 3)
        self.assertTrue(all(call.kwargs["before_send"] is None
                            and call.kwargs["remaining_seconds"] is None
                            for call in transport.call_args_list))

    def test_cancelled_or_lost_ack_remains_unknown_and_never_replays_create(self):
        for failure in ("cancel", "timeout"):
            with self.subTest(failure=failure):
                publisher, _client, peer, clock, owned, _current, arguments = self._fixture()
                peer.failure = failure
                with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns):
                    with self.assertRaises(SandboxError):
                        publisher.create("fixture", **arguments, before_send=lambda: None,
                                         remaining_seconds=clock.remaining)
                    self.assertEqual(publisher.pending_outcome(), ("CreateProvider", REQUEST, "unknown"))
                    with self.assertRaises(SandboxError):
                        publisher.create("fixture", **arguments, before_send=lambda: None,
                                         remaining_seconds=clock.remaining)
                self.assertEqual(peer.calls.count("CreateProvider"), 1)
                self.assertTrue(peer.futures[2].cancelled)
                self.assertFalse(peer.futures[2].request.provider.credentials)
                self.assertFalse(owned)
                self.assertEqual(publisher.pending_outcome(), ("CreateProvider", REQUEST, "unknown"))

    def test_foreign_create_ack_is_not_adopted_and_applied_receipt_is_retained(self):
        publisher, _client, peer, clock, owned, _current, arguments = self._fixture()
        peer.ack_workspace = "other"
        with patch("openshell.sandbox.time.time_ns", side_effect=clock.time_ns):
            with self.assertRaises(SandboxError):
                publisher.create("fixture", **arguments, before_send=lambda: None,
                                 remaining_seconds=clock.remaining)
        self.assertEqual(peer.calls.count("CreateProvider"), 1)
        self.assertFalse(owned)
        self.assertEqual(publisher.pending_outcome(), ("CreateProvider", REQUEST, "applied"))
