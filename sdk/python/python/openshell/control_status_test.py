# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Actual generated-wire projection with a synthetic, offline RPC transport."""

from copy import deepcopy

import pytest

from openshell._proto import datamodel_pb2, openshell_pb2, sandbox_pb2
from openshell.sandbox import SandboxClient, SandboxError


def _sandbox():
    return openshell_pb2.Sandbox(
        metadata=datamodel_pb2.ObjectMeta(
            id="fixture-sandbox-id", name="reviewer", workspace="team", resource_version=19
        ),
        status=openshell_pb2.SandboxStatus(
            phase=openshell_pb2.SANDBOX_PHASE_READY,
            current_policy_version=7,
            main_process_instance_id="process-2",
            configuration_admission=openshell_pb2.SandboxConfigurationAdmission(
                instance_id="configuration-3",
                state=openshell_pb2.CONFIGURATION_ADMISSION_STATE_ACCEPTED,
                policy_version=7,
                policy_hash="a" * 64,
                config_revision=13,
                provider_env_revision=5,
            ),
        ),
    )


class Stub:
    def __init__(self):
        self.sandbox = _sandbox()
        self.calls = []
        self.change_on_second_read = False
        self.policy = openshell_pb2.GetSandboxPolicyStatusResponse(
            active_version=7,
            revision=openshell_pb2.SandboxPolicyRevision(
                version=7, policy_hash="a" * 64,
                status=openshell_pb2.POLICY_STATUS_LOADED,
                policy=sandbox_pb2.SandboxPolicy(version=1),
            ),
        )

    def GetSandbox(self, request, *, timeout):
        self.calls.append(("sandbox", deepcopy(request), timeout))
        result = deepcopy(self.sandbox)
        if self.change_on_second_read and len(self.calls) == 3:
            result.metadata.resource_version += 1
        return openshell_pb2.SandboxResponse(sandbox=result)

    def GetSandboxPolicyStatus(self, request, *, timeout):
        self.calls.append(("policy", deepcopy(request), timeout))
        return deepcopy(self.policy)


def _client(stub):
    client = object.__new__(SandboxClient)
    client._stub = stub
    client._timeout = 2
    return client


def test_active_policy_projection_uses_explicit_version_and_preserves_native_generations():
    stub = Stub()
    status = _client(stub).get_control_status("reviewer", workspace="team")
    assert status.sandbox_id == "fixture-sandbox-id"
    assert status.main_process_instance_id == "process-2"
    assert status.configuration_admission.instance_id == "configuration-3"
    assert status.configuration_admission.config_revision == 13
    assert status.configuration_admission.provider_env_revision == 5
    assert status.active_policy_version == status.policy_version == 7
    assert status.policy_hash == "a" * 64
    assert sandbox_pb2.SandboxPolicy.FromString(status.policy_bytes).version == 1
    assert [row[0] for row in stub.calls] == ["sandbox", "policy", "sandbox"]
    request = stub.calls[1][1]
    assert request.sandbox == "reviewer" and request.version == 7 and not getattr(request, "global")
    assert request.workspace_scope.workspace == "team"


def test_observation_refuses_torn_deleted_unscoped_and_missing_active_policy():
    stub = Stub()
    stub.change_on_second_read = True
    with pytest.raises(SandboxError, match="changed"):
        _client(stub).get_control_status("reviewer", workspace="team")
    stub = Stub()
    stub.policy.active_version = 8
    with pytest.raises(SandboxError, match="changed"):
        _client(stub).get_control_status("reviewer", workspace="team")
    for mutate in (
        lambda sandbox: setattr(sandbox.status, "current_policy_version", 0),
        lambda sandbox: setattr(sandbox.metadata, "workspace", "other"),
        lambda sandbox: sandbox.metadata.deletion_time.SetInParent(),
    ):
        stub = Stub()
        mutate(stub.sandbox)
        with pytest.raises(SandboxError, match="unavailable"):
            _client(stub).get_control_status("reviewer", workspace="team")
        assert len(stub.calls) == 1
    stub = Stub()
    stub.sandbox.status.ClearField("configuration_admission")
    assert _client(stub).get_control_status("reviewer", workspace="team").configuration_admission is None
