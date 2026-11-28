# SPDX-License-Identifier: Apache-2.0
"""AUTHORED UNRUN actual SDK/generated-message cases, controlled RPC DATA only."""

import unittest

from openshell import guarded_credentials_test as fixtures
from openshell.guarded_credentials import EndpointlessCredentialPublisher
from openshell.guarded_provider_union import (
    StaticModelBearerPublisher, StaticModelPublication, observe_guarded_provider_union,
    static_model_bearer_profile,
)
from openshell.sandbox import SandboxError


class StaticModelPublisherTest(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.GuardedCredentialsTest()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def model(self, operator=None):
        f = self.fixture
        profile, pin = static_model_bearer_profile(profile_id="fixture-model-static",
                                                  env_key="NVIDIA_API_KEY")
        peer = fixtures._Peer(profile)
        client = f.client(peer)
        publisher = StaticModelBearerPublisher(client=client, workspace="default",
            installation_id="explicit-source-fixture", profile=profile, profile_pin=pin,
            env_key="NVIDIA_API_KEY", connection_identity="owned-inference-record",
            require_operator_current=(lambda: None) if operator is None else operator,
            require_installation_current=lambda: None, record_created=f.record,
            require_owned=f.require_owned)
        return publisher, peer

    def test_explicit_model_create_and_update_have_no_source_expiry(self):
        f = self.fixture
        publisher, peer = self.model()
        owned = publisher.create("owned-model", secret_value=fixtures._INERT,
            request_id=fixtures._CREATE_ID, deadline_unix_millis=f.deadline)
        original = publisher.current_publication(owned)
        self.assertIs(type(original), StaticModelPublication)
        publisher.require_value_current(owned, original, fixtures._INERT)
        changed = publisher.publish(owned, expected_resource_version=1,
            secret_value="INERT_CHANGED_STATIC_SOURCE", request_id=fixtures._UPDATE_ID,
            deadline_unix_millis=f.deadline)
        self.assertEqual(changed.resource_version, 2)
        publisher.require_value_current(owned, changed, "INERT_CHANGED_STATIC_SOURCE")
        with self.assertRaises(SandboxError):
            publisher.require_value_current(owned, changed, fixtures._INERT)
        requests = [request for method, request in peer.calls
                    if method in {"CreateProvider", "UpdateProvider"}]
        self.assertEqual(len(requests), 2)
        self.assertTrue(all(not request.provider.credential_expiration_times for request in requests))
        self.assertFalse(hasattr(changed, "expiration_unix_millis"))
        self.assertEqual(peer.writes, 2, "only the explicit operator calls mutate this fixture")

    def test_model_domain_cannot_supply_body_ttl_or_weaken_expiring_mcp(self):
        f = self.fixture
        publisher, peer = self.model()
        with self.assertRaises(TypeError):
            publisher.create("wrong", secret_value=fixtures._INERT,
                expiration_unix_millis=f.deadline, request_id=fixtures._CREATE_ID,
                deadline_unix_millis=f.deadline)
        self.assertFalse(peer.calls)
        strict = f.make()
        self.assertIs(type(strict), EndpointlessCredentialPublisher)
        with self.assertRaises(SandboxError):
            strict.create("mcp-no-expiry", secret_value=fixtures._INERT,
                expiration_unix_millis=None, request_id=fixtures._CREATE_ID,
                deadline_unix_millis=f.deadline)
        self.assertFalse(any(name == "CreateProvider" for name, _ in f.peer.calls))

    def test_mutation_requires_explicit_operator_but_existing_value_read_does_not(self):
        f, phase = self.fixture, [False]
        def operator():
            if not phase[0]:
                raise SandboxError("explicit installer operation is absent")
        publisher, peer = self.model(operator)
        with self.assertRaises(SandboxError):
            publisher.create("owned-model", secret_value=fixtures._INERT,
                request_id=fixtures._CREATE_ID, deadline_unix_millis=f.deadline)
        self.assertFalse(peer.calls)
        phase[0] = True
        owned = publisher.create("owned-model", secret_value=fixtures._INERT,
            request_id=fixtures._CREATE_ID, deadline_unix_millis=f.deadline)
        publication = publisher.current_publication(owned)
        phase[0] = False
        publisher.require_value_current(owned, publication, fixtures._INERT)
        with self.assertRaises(SandboxError):
            publisher.publish(owned, expected_resource_version=1, secret_value=fixtures._INERT,
                request_id=fixtures._UPDATE_ID, deadline_unix_millis=f.deadline)
        self.assertEqual(peer.writes, 1)


def qualify_actual_mixed_native_snapshot(*, client, sandbox, workspace, precondition,
                                         mcp_bindings, static_models, signing_models,
                                         peer, actual_config, remaining_seconds):
    """UNRUN: executor supplies real explicit SDK owners + inert generated DATA.

    Signing ownership must come from the actual normal signing profile/operator
    fixtures, never object.__new__/fake Bootstrap fields. No credential/RPC
    authority is granted by the generated GetConfig response itself.
    """
    assert mcp_bindings and static_models and signing_models
    def read(config):
        peer.config = config
        return observe_guarded_provider_union(client, sandbox, workspace=workspace,
            precondition=precondition, mcp_bindings=mcp_bindings,
            static_models=static_models, signing_models=signing_models,
            deadline_unix_millis=precondition.deadline_unix_millis,
            remaining_seconds=remaining_seconds)
    result = read(actual_config)
    assert result.config_bytes == actual_config.SerializeToString(deterministic=True)
    assert result.precondition_bytes == precondition.SerializeToString(deterministic=True)
    rows = actual_config.guarded_provider_credential_observation.bindings
    model_id = static_models[0].ownership.provider_id
    signing_id = signing_models[0].ownership.provider_id
    assert len([row for row in rows if row.provider_id == signing_id]) == 3
    assert all(not row.HasField("expiration_time") for row in rows if row.provider_id == model_id)
    variants = []
    for mutate in ("missing", "extra", "static_expiry", "config_pin", "handle", "old_peer"):
        config = type(actual_config).FromString(actual_config.SerializeToString(deterministic=True))
        data = config.guarded_provider_credential_observation.bindings
        if mutate == "missing":
            del data[-1]
        elif mutate == "extra":
            data.add().CopyFrom(data[0])
        elif mutate == "old_peer":
            config.supports_guarded_provider_credential_observation = False
        else:
            selected = [row for row in data if row.provider_id ==
                        (signing_id if mutate == "handle" else model_id)]
            assert selected
            if mutate == "static_expiry":
                for row in selected:
                    row.expiration_time.FromMilliseconds(precondition.deadline_unix_millis + 1000)
            elif mutate == "config_pin":
                selected[0].provider_config_sha256 = "0" * 64
            else:
                selected[0].credential_identity = "refresh:NOT_A_PUBLIC_IDENTITY"
        variants.append(config)
    for config in variants:
        try:
            read(config)
        except SandboxError:
            pass
        else:
            raise AssertionError("partial/foreign/old/mislabeled mixed source DATA accepted")
    return {"actual_complete_mcp_static_model_and_signing_keys": True,
            "no_static_expiry_inferred": True, "native_or_model_acceptance": False}
