# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Capture a current native target through the existing pure owner status read.

The returned values are observations and equality preconditions. They do not
authorize an original Runner, Run, Action, credential, or helper execution.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import time
import uuid
import unicodedata

from ._proto import openshell_pb2 as pb, sandbox_pb2 as sb
from .sandbox import SandboxError

_ISSUER = object()
_RECEIPT = "guarded-exec-target-v1"
_KERNEL_RECEIPT = "guarded-exec-target-kernel-v1"
_INPUT_BYTES = 16 * 1024 * 1024


def _require(value, reason):
    if not value:
        raise SandboxError(reason)


def _uuid(value):
    try:
        parsed = uuid.UUID(value)
        return type(value) is str and parsed.int != 0 and str(parsed) == value
    except (TypeError, ValueError, AttributeError):
        return False


def _closed(message):
    raw = message.SerializeToString(deterministic=True)
    detached = type(message)()
    detached.CopyFrom(message)
    detached.DiscardUnknownFields()
    _require(detached.SerializeToString(deterministic=True) == raw,
             "native target contains unsupported fields")
    return raw


@dataclass(frozen=True, init=False, eq=False)
class GuardedExecTarget:
    """One SDK-issued snapshot, retaining the caller's original input and cap.

    No ``from_dict`` constructor exists. Native execution independently compares
    the actual current owner/configuration and applies its launch guard.
    """

    def __init__(self, *, _issuer, client, sandbox, sandbox_id, workspace, request_id, stdin,
                 config_bytes, precondition_bytes, owner_session_id,
                 deadline_unix_millis, remaining_seconds, monotonic_deadline):
        _require(_issuer is _ISSUER, "native target requires an actual SDK capture")
        for name, value in locals().copy().items():
            if name not in {"self", "_issuer"}:
                object.__setattr__(self, "_" + name, value)

    @property
    def client(self):
        return self._client

    @property
    def sandbox(self):
        return self._sandbox

    @property
    def workspace(self):
        return self._workspace

    @property
    def sandbox_id(self):
        return self._sandbox_id

    @property
    def request_id(self):
        return self._request_id

    @property
    def owner_session_id(self):
        return self._owner_session_id

    @property
    def stdin(self):
        return self._stdin

    @property
    def config(self):
        return sb.GetSandboxConfigResponse.FromString(self._config_bytes)

    @property
    def precondition(self):
        self.remaining_seconds()
        return pb.ExecSandboxPrecondition.FromString(self._precondition_bytes)

    def remaining_seconds(self):
        original = self._remaining_seconds()
        _require(type(original) in (int, float) and math.isfinite(original)
                 and 0 < original <= 120, "original native target budget expired")
        value = min(original, self._monotonic_deadline - time.monotonic(),
                    (self._deadline_unix_millis - time.time_ns() // 1_000_000) / 1000)
        _require(value > 0, "original native target deadline expired")
        return value


@dataclass(frozen=True, init=False, eq=False)
class GuardedExecTargetObservation:
    """Current native facts before a model Action or helper input exists.

    This view has no request fence, stdin or effect precondition. It cannot
    start an Agent or grant guarded network origin to a persistent Agent.
    """

    def __init__(self, *, _issuer, client, sandbox, sandbox_id, workspace,
                 config_bytes, precondition_bytes, owner_session_id,
                 deadline_unix_millis, remaining_seconds, monotonic_deadline):
        _require(_issuer is _ISSUER, "native observation requires an actual SDK read")
        for name, value in locals().copy().items():
            if name not in {"self", "_issuer"}:
                object.__setattr__(self, "_" + name, value)

    client = GuardedExecTarget.client
    sandbox = GuardedExecTarget.sandbox
    sandbox_id = GuardedExecTarget.sandbox_id
    workspace = GuardedExecTarget.workspace
    owner_session_id = GuardedExecTarget.owner_session_id
    config = GuardedExecTarget.config
    remaining_seconds = GuardedExecTarget.remaining_seconds

    @property
    def observed_precondition(self):
        self.remaining_seconds()
        return pb.ExecSandboxPrecondition.FromString(self._precondition_bytes)

    @property
    def kernel_observation(self):
        """Explicit retained-Confirm view; unavailable on old/unsupported peers.

        Obtain it from a fresh require_kernel_confirmation=True read, retain the
        SAME original observation, and compare fresh owner/config/provider/SVID
        facts in the actual admission owner. It is not a cached readiness lease.
        """
        return _kernel_observation(self)


@dataclass(frozen=True)
class NativeKernelCapabilityEvidence:
    inheritable: int
    permitted: int
    effective: int
    bounding: int
    ambient: int


@dataclass(frozen=True)
class NativeKernelSeccompEvidence:
    new_listener: bool
    notification_round_trip: bool
    id_validation: bool
    addfd_send: bool
    retained_socket_operation: bool
    proc_fd_identity: bool
    task_memory_read: bool
    task_memory_write: bool
    cancellation: bool
    task_memory_writes_disabled: bool


@dataclass(frozen=True)
class NativeLinuxKernelAuditEvidence:
    capabilities: NativeKernelCapabilityEvidence
    no_new_privileges: bool
    sandbox_dumpable: bool
    child_dumpable: bool
    core_limit_zero: bool
    native_architecture: str
    kernel_release: str
    seccomp: NativeKernelSeccompEvidence
    landlock_abi: int
    landlock_allow_deny: bool
    udp_dns_round_trip: bool
    tcp_dns_round_trip: bool
    tcp_allow_round_trip: bool
    tcp_deny_round_trip: bool


@dataclass(frozen=True, init=False, eq=False)
class GuardedExecKernelObservation:
    """Retained backend Confirm plus the SAME current read association.

    The audit was measured before boundary startup/at its original Confirm.
    Report freshness establishes current installation/owner correspondence; it
    does not rerun the kernel exercises. This snapshot grants nothing, holds no
    lease and never replaces fresh native reads, admission or guarded entry.
    """

    def __init__(self, *, _issuer, source, audit, generation, session):
        _require(_issuer is _ISSUER and type(source) is GuardedExecTargetObservation,
                 "kernel observation requires the actual SDK target read")
        for name, value in (("_source", source), ("_audit", audit),
                            ("_generation", generation), ("_session", session)):
            object.__setattr__(self, name, value)

    def remaining_seconds(self):
        return self._source.remaining_seconds()

    @property
    def scope(self):
        self.remaining_seconds()
        return "backend-validated-confirm"

    @property
    def audit(self):
        self.remaining_seconds()
        return self._audit

    @property
    def boundary_generation(self):
        self.remaining_seconds()
        return self._generation

    @property
    def boundary_session_id(self):
        self.remaining_seconds()
        return self._session

    @property
    def owner_session_id(self):
        self.remaining_seconds()
        return self._source.owner_session_id

    @property
    def observed_precondition(self):
        return self._source.observed_precondition

    @property
    def config(self):
        self.remaining_seconds()
        return self._source.config


def _kernel_text(value, bound):
    # Preserve exact retained UTF-8 values; reject controls rather than silently
    # replacing/normalizing the backend's original generation or uname fields.
    return (type(value) is str and 0 < len(value.encode("utf-8")) <= bound
            and not any(unicodedata.category(char) == "Cc" for char in value))


def _kernel_observation(source):
    source.remaining_seconds()
    config = source.config
    _require("guarded_kernel_confirmation" in config.DESCRIPTOR.fields_by_name
             and config.HasField("guarded_kernel_confirmation"),
             "current retained kernel confirmation is unavailable; no fallback")
    retained = config.guarded_kernel_confirmation
    _require(len(_closed(retained)) <= 4096 and retained.scope == 1
             and _kernel_text(retained.boundary_generation, 256)
             and _uuid(retained.boundary_session_id)
             and retained.boundary_session_id == source.observed_precondition.process_instance_id
             and config.guarded_exec_target_session_id == source.owner_session_id
             and retained.HasField("audit"),
             "retained kernel confirmation does not match this actual target")
    raw = retained.audit
    _require(raw.HasField("capabilities") and raw.HasField("seccomp"),
             "complete retained kernel audit is required")
    def present(message, names):
        _require(all(message.HasField(name) for name in names),
                 "retained kernel audit has missing measured fields")
        return {name: getattr(message, name) for name in names}
    caps = NativeKernelCapabilityEvidence(**present(raw.capabilities,
        ("inheritable", "permitted", "effective", "bounding", "ambient")))
    seccomp = NativeKernelSeccompEvidence(**present(raw.seccomp,
        ("new_listener", "notification_round_trip", "id_validation", "addfd_send",
         "retained_socket_operation", "proc_fd_identity", "task_memory_read",
         "task_memory_write", "cancellation", "task_memory_writes_disabled")))
    values = present(raw, ("no_new_privileges", "sandbox_dumpable", "child_dumpable",
        "core_limit_zero", "landlock_abi", "landlock_allow_deny", "udp_dns_round_trip",
        "tcp_dns_round_trip", "tcp_allow_round_trip", "tcp_deny_round_trip"))
    _require(all(value == 0 for value in vars(caps).values())
             and values["no_new_privileges"] and not values["sandbox_dumpable"]
             and values["child_dumpable"] and values["core_limit_zero"]
             and all(getattr(seccomp, name) for name in
                 ("new_listener", "notification_round_trip", "id_validation", "addfd_send",
                  "retained_socket_operation", "proc_fd_identity", "task_memory_read", "task_memory_write"))
             and (seccomp.cancellation or seccomp.task_memory_writes_disabled)
             and values["landlock_abi"] >= 3
             and all(values[name] for name in ("landlock_allow_deny", "udp_dns_round_trip",
                 "tcp_dns_round_trip", "tcp_allow_round_trip", "tcp_deny_round_trip"))
             and _kernel_text(raw.native_architecture, 128)
             and _kernel_text(raw.kernel_release, 256),
             "retained native kernel audit is incomplete")
    audit = NativeLinuxKernelAuditEvidence(capabilities=caps, seccomp=seccomp,
        native_architecture=raw.native_architecture, kernel_release=raw.kernel_release, **values)
    result = GuardedExecKernelObservation(_issuer=_ISSUER, source=source, audit=audit,
        generation=retained.boundary_generation, session=retained.boundary_session_id)
    result.remaining_seconds()
    return result


def observe_guarded_exec_target(client, sandbox, *, sandbox_id, workspace,
                                deadline_unix_millis, remaining_seconds,
                                before_send, observe_call, require_kernel_confirmation=False):
    """Read current native facts before a future helper BODY/input exists.

    Call this synchronous SDK method in the original owner's retained worker.
    ``before_send`` bridges to that SAME owner loop and must return None; the
    observer retains the real cancellable read future. Neither hook is authority.
    No fence, lifecycle frame, future model Action, input or credential is
    manufactured for this pure query. Ordinary persistent task lifecycle and
    later per-BODY fixed helper effects retain their separate actual owners.
    """
    from .sandbox import SandboxClient, _workspace_scope
    _require(type(require_kernel_confirmation) is bool,
             "kernel observation selector must be an exact boolean")

    _require(type(client) is SandboxClient, "actual supported sandbox client required")
    _require(type(sandbox) is str and sandbox and type(workspace) is str and workspace,
             "original scoped native sandbox required")
    _require(_uuid(sandbox_id), "actual original retained sandbox identity required")
    _require(type(deadline_unix_millis) is int and 0 < deadline_unix_millis < 2**53
             and callable(remaining_seconds) and callable(before_send) and callable(observe_call),
             "original signed deadline, monotonic budget and owned read hooks required")
    original = remaining_seconds()
    wall = (deadline_unix_millis - time.time_ns() // 1_000_000) / 1000
    _require(type(original) in (int, float) and math.isfinite(original)
             and 0 < original <= 120 and 0 < wall <= 120,
             "original native target deadline expired or is inconsistent")
    anchor = time.monotonic() + min(original, wall)
    read = client._guarded_read
    _require(read.__self__ is client and read.__func__ is SandboxClient._guarded_read,
             "actual supported SDK read method required")
    response = read("GetSandboxProviderStatus", pb.GetSandboxProviderStatusRequest(
        workspace_scope=_workspace_scope(workspace), sandbox=sandbox, provider="",
        receipt_id=_KERNEL_RECEIPT if require_kernel_confirmation else _RECEIPT,
        guarded_exec_request_id="", guarded_exec_target=True,
    ), deadline_unix_millis=deadline_unix_millis, remaining_seconds=remaining_seconds,
        before_send=before_send, observe_call=observe_call)
    _require(type(response) is pb.GetSandboxProviderStatusResponse,
             "genuine native target response required")
    _closed(response)
    _require(not response.HasField("status") and not response.HasField("guarded_exec")
             and response.HasField("guarded_exec_target"),
             "current native target is unavailable; no legacy fallback")
    config = response.guarded_exec_target
    config_bytes = _closed(config)
    _require(config.workspace == workspace and config.configuration_admitted
             and not config.configuration_error and config.HasField("policy")
             and not config.HasField("guarded_exec_bootstrap")
             and config.supports_guarded_exec and config.supports_guarded_exec_network,
             "current admitted guarded native owner is unavailable")
    raw = config.guarded_exec_target_precondition
    _require(type(raw) is bytes and 0 < len(raw) <= 2048,
             "bounded actual native target projection required")
    try:
        expected = pb.ExecSandboxPrecondition.FromString(raw)
    except Exception as error:
        raise SandboxError("invalid native target projection") from error
    _require(_closed(expected) == raw, "canonical native target projection required")
    _require(all(_uuid(value) for value in (
        expected.sandbox_id, expected.main_process_instance_id,
        expected.configuration_instance_id, expected.provider_attachment_epoch,
        expected.process_instance_id, config.guarded_exec_target_session_id,
    )) and expected.policy_version and expected.config_revision and expected.provider_env_revision
        and len(expected.policy_hash) == 64
        and all(char in "0123456789abcdef" for char in expected.policy_hash),
        "actual complete native target identities required")
    _require(not expected.timeout_seconds and not expected.deadline_unix_millis
             and not expected.stdin_sha256 and not expected.standalone_process,
             "native target observation must not carry execution authority")
    _require(expected.sandbox_id == sandbox_id
             and expected.configuration_instance_id == config.configuration_instance_id
             and expected.policy_version == config.version and expected.policy_hash == config.policy_hash
             and expected.config_revision == config.config_revision
             and expected.provider_env_revision == config.provider_env_revision
             and expected.provider_attachment_epoch == config.provider_attachment_epoch,
             "native target and configuration snapshots differ")
    captured = GuardedExecTargetObservation(_issuer=_ISSUER, client=client, sandbox=sandbox,
        sandbox_id=sandbox_id, workspace=workspace, config_bytes=config_bytes,
        precondition_bytes=expected.SerializeToString(deterministic=True),
        owner_session_id=config.guarded_exec_target_session_id,
        deadline_unix_millis=deadline_unix_millis, remaining_seconds=remaining_seconds,
        monotonic_deadline=anchor)
    captured.remaining_seconds()
    if require_kernel_confirmation:
        captured.kernel_observation  # Decode presence, bounds and exact association now.
    return captured


def capture_guarded_exec_target(client, sandbox, *, sandbox_id, workspace, request_id, stdin,
                                deadline_unix_millis, remaining_seconds,
                                before_send, observe_call):
    """Bind a fresh actual target to an existing original per-BODY helper input.

    This preserves the original API. It must be called after that real BODY and
    its deterministic fence/input exist. It does not prebuild an Agent's future
    invocation, allocate a helper, or authorize the caller's original Action.
    """
    _require(_uuid(request_id), "original canonical operation fence required")
    _require(type(stdin) is bytes and len(stdin) <= _INPUT_BYTES,
             "bounded original complete helper input required")
    _require(type(deadline_unix_millis) is int and 0 < deadline_unix_millis < 2**53,
             "original signed deadline required")
    wall = (deadline_unix_millis - time.time_ns() // 1_000_000) / 1000
    _require(0 < wall <= 120, "original native target deadline expired or is inconsistent")
    timeout_seconds = math.ceil(wall)  # Capture before the read; never renew it.
    observed = observe_guarded_exec_target(client, sandbox, sandbox_id=sandbox_id,
        workspace=workspace, deadline_unix_millis=deadline_unix_millis,
        remaining_seconds=remaining_seconds, before_send=before_send, observe_call=observe_call)
    expected = observed.observed_precondition
    expected.timeout_seconds = timeout_seconds
    expected.deadline_unix_millis = deadline_unix_millis
    expected.stdin_sha256 = hashlib.sha256(stdin).hexdigest()
    expected.standalone_process = True
    captured = GuardedExecTarget(_issuer=_ISSUER, client=client, sandbox=sandbox,
        sandbox_id=sandbox_id, workspace=workspace, request_id=request_id, stdin=stdin,
        config_bytes=observed._config_bytes,
        precondition_bytes=expected.SerializeToString(deterministic=True),
        owner_session_id=observed.owner_session_id,
        deadline_unix_millis=deadline_unix_millis, remaining_seconds=remaining_seconds,
        monotonic_deadline=observed._monotonic_deadline)
    captured.remaining_seconds()
    return captured
