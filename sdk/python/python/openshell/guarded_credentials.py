# SPDX-License-Identifier: Apache-2.0
"""Endpointless credential publication and guarded snapshot correspondence.

Publication is an explicit OUTSIDE-workload installation/credential-plane
operation using the existing Admin RPCs. Observation never creates or repairs.
These in-process values establish correspondence, not user approval or identity.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import uuid
from dataclasses import dataclass

from ._proto import datamodel_pb2, openshell_pb2
from .provider_bootstrap import profile_sha256
from .sandbox import SandboxClient, SandboxError


def _require(condition, message):
    if not condition:
        raise SandboxError(message)


def _uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except (ValueError, TypeError, AttributeError):
        return False


def _current(callback):
    _require(callable(callback) and callback() is None, "credential owner is not current")


def _snapshot(value):
    return json.dumps(vars(value).copy(), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


@dataclass(frozen=True)
class EndpointlessProviderOwnership:
    """Actual Create ACK; the protected installer's require_owned validates custody."""

    installation_id: str
    gateway_endpoint: str
    workspace: str
    name: str
    provider_id: str
    resource_version: int
    profile_id: str
    profile_sha256: str
    env_key: str
    create_request_id: str
    connection_identity: str | None = None


@dataclass(frozen=True)
class CredentialPublication:
    """Detached acknowledgement; no token, secret reference or execution grant."""

    provider_id: str
    resource_version: int
    request_id: str
    expiration_unix_millis: int


@dataclass(frozen=True)
class GuardedCredentialObservation:
    """One actual same-GetConfig provider snapshot, not a credential lease."""

    provider_id: str
    resource_version: int
    provider_env_revision: int
    provider_attachment_epoch: str
    credential_identity: str
    env_key: str
    endpoints: tuple[tuple[str, int, str], ...]
    expiration_unix_millis: int
    precondition_sha256: str


@dataclass(frozen=True)
class GuardedCredentialBinding:
    """One actual protected publisher/ACK and its explicitly admitted endpoints.

    This is an input to complete-census comparison, never a new ownership ledger
    or grant. The publisher must still validate its original durable Create ACK.
    """

    publisher: EndpointlessCredentialPublisher
    ownership: EndpointlessProviderOwnership
    publication: CredentialPublication
    endpoints: tuple[tuple[str, int, str], ...]


def _env_key(value):
    return (type(value) is str and value.isascii() and 0 < len(value) <= 128
            and value[0] not in "0123456789"
            and all(char in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for char in value))


def mcp_bearer_profile(*, profile_id, env_key):
    """Build genuine generated metadata for EXPLICIT per-connection import.

    The operator supplies distinct nonsecret IDs/keys from its actual connection
    configuration. No default, discovery, import, Create, token or hash constant
    is supplied here. Import through the existing profile API and retain that
    actual profile/semantic pin in the protected installation record.
    """
    _require(type(profile_id) is str and 0 < len(profile_id) <= 128
             and profile_id[0].isalnum() and profile_id.isascii()
             and all(char.isalnum() or char in "-_" for char in profile_id)
             and _env_key(env_key), "explicit profile ID and distinct connection env key required")
    profile = openshell_pb2.ProviderProfile(id=profile_id,
        display_name="MCP outside-workload bearer",
        category=openshell_pb2.PROVIDER_PROFILE_CATEGORY_DATA,
        description="Explicit per-connection bearer for policy-bound guarded MCP")
    profile.credentials.add(name="access_token", env_vars=[env_key], required=True,
                            auth_style="bearer", header_name="authorization")
    return profile, profile_sha256(profile)


class EndpointlessCredentialPublisher:
    """Explicit operator Create/credential Update; never attach, refresh or replay.

    The existing client must use full mTLS and rpc_retries=False. The protected
    installation callbacks establish real ownership; names/this class do not.
    An unknown/applied mutation remains pending if its ACK/readback is lost.
    """

    def __init__(self, *, client, workspace, installation_id, profile, profile_pin,
                 env_key, require_installation_current, record_created, require_owned,
                 connection_identity=None):
        _require(type(client) is SandboxClient and client._guarded_channel is not None,
                 "credential publisher requires the non-retrying full-mTLS client")
        _require(type(profile) is openshell_pb2.ProviderProfile,
                 "genuine generated endpointless profile required")
        self._profile = openshell_pb2.ProviderProfile.FromString(profile.SerializeToString())
        self._pin, self._key = profile_pin, env_key
        self._validate_profile(self._profile)
        _require(type(workspace) is str and 0 < len(workspace) <= 256
                 and type(installation_id) is str and 0 < len(installation_id) <= 256,
                 "explicit installation and workspace required")
        self._client, self._workspace, self._installation = client, workspace, installation_id
        _require(connection_identity is None or (type(connection_identity) is str
                 and 0 < len(connection_identity) <= 256), "actual connection identity required")
        self._connection_identity = connection_identity
        self._require_current, self._record_created = require_installation_current, record_created
        self._require_owned, self._pending = require_owned, None
        self._last_publication = self._last_ownership = None
        self._publication_snapshot = self._ownership_snapshot = None
        self._published_value_pin = None
        self._operation_lock = threading.Lock()
        _current(self._require_current)

    def _credential_auth_style(self):
        return "bearer"

    def _validate_profile(self, profile):
        _require(profile_sha256(profile) == self._pin and profile.id
                 and not profile.endpoints and not profile.binaries
                 and not profile.discovery.credentials and not profile.annotations
                 and len(profile.credentials) == 1,
                 "endpointless profile differs from the selected semantic pin")
        item = profile.credentials[0]
        _require(item.required and list(item.env_vars) == [self._key]
                 and item.auth_style == self._credential_auth_style() and item.header_name == "authorization"
                 and not item.query_param and not item.path_template
                 and not item.HasField("refresh") and not item.HasField("token_grant")
                 and type(self._key) is str and self._key.isascii()
                 and 0 < len(self._key) <= 128
                 and all(char in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for char in self._key)
                 and self._key[0] not in "0123456789",
                 "one exact static bearer credential required")

    def _scope(self):
        return datamodel_pb2.WorkspaceSelector(workspace=self._workspace)

    def _call(self, method, request, *, deadline_unix_millis, observe_call=None, mutation=False,
              before_send=None, remaining_seconds=None):
        _current(self._require_current)
        if mutation:
            _require(self._pending is None, "credential publication is pending; no replay")
            _require(_uuid(request.request_id), "explicit original publication request ID required")
            self._pending = (method, request.request_id, "unknown")  # before send
        response = self._client._guarded_read(method, request,
            deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
            before_send=before_send, remaining_seconds=remaining_seconds)
        if mutation:
            self._pending = (method, request.request_id, "applied")
        _current(self._require_current)
        return response

    def _preflight(self, *, deadline_unix_millis, observe_call, before_send=None,
                   remaining_seconds=None):
        support = self._call("ListProviderProfiles", openshell_pb2.ListProviderProfilesRequest(
            workspace_scope=self._scope(), page_size=1),
            deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
            before_send=before_send, remaining_seconds=remaining_seconds)
        _require(support.supports_guarded_provider_credentials is True,
                 "old/mixed gateway has no guarded credential support; no mutation sent")
        response = self._call("GetProviderProfile", openshell_pb2.GetProviderProfileRequest(
            workspace_scope=self._scope(), id=self._profile.id),
            deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
            before_send=before_send, remaining_seconds=remaining_seconds)
        self._validate_profile(response.profile)
        _require(response.profile.scope == "workspace" and response.profile.resource_version > 0,
                 "explicitly imported workspace profile required")

    def _owned(self, ownership):
        _require(type(ownership) is EndpointlessProviderOwnership
                 and ownership.installation_id == self._installation
                 and ownership.gateway_endpoint == self._client._endpoint
                 and ownership.workspace == self._workspace
                 and ownership.profile_id == self._profile.id
                 and ownership.profile_sha256 == self._pin and ownership.env_key == self._key
                 and ownership.connection_identity == self._connection_identity
                 and _uuid(ownership.provider_id) and ownership.resource_version > 0,
                 "provider does not belong to this protected installation")
        _require(self._require_owned(ownership) is None, "provider ownership is unproven")

    def _secret(self, value, expiration):
        _require(type(value) is str and 0 < len(value.encode()) <= 8192
                 and not any(char in value for char in ("\r", "\n", "\0")),
                 "bounded outside-workload bearer value required")
        _require(type(expiration) is int and time.time_ns() // 1_000_000 < expiration < 2**53,
                 "actual future credential expiration required")

    def _set_expiration(self, provider, expiration):
        provider.credential_expiration_times[self._key].FromMilliseconds(expiration)

    def _publication(self, provider_id, resource_version, request_id, expiration):
        return CredentialPublication(provider_id, resource_version, request_id, expiration)

    def _remember_publication_secret(self, value):
        # Actual acknowledged value equality, private host memory only. This
        # is not a source version, exported receipt or lifetime permission.
        self._published_value_pin = hashlib.sha256(value.encode()).digest()

    def require_value_current(self, ownership, publication, value):
        _require(self.current_publication(ownership) is publication
                 and type(value) is str and type(self._published_value_pin) is bytes
                 and hmac.compare_digest(hashlib.sha256(value.encode()).digest(), self._published_value_pin),
                 "actual current credential differs from the retained native ACK")

    def create(self, name, *, secret_value, expiration_unix_millis, request_id,
               deadline_unix_millis, observe_call=None, before_send=None,
               remaining_seconds=None):
        """Explicit installation action only. Existing names are never adopted.

        Optional hooks use the SAME checked transport as publish: a synchronous
        None-or-raise before_send and the caller's original remaining_seconds
        budget are passed unchanged to both preflight reads and the final
        Create. An async owner check needs its real synchronous owner-loop
        bridge; returning a coroutine is refused, never silently ignored.
        These callbacks provide currentness/cap correspondence, not permission.
        """
        _require(self._operation_lock.acquire(blocking=False), "credential operation already owned")
        try:
            return self._create(name, secret_value=secret_value,
                expiration_unix_millis=expiration_unix_millis, request_id=request_id,
                deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
                before_send=before_send, remaining_seconds=remaining_seconds)
        finally:
            self._operation_lock.release()

    def _create(self, name, *, secret_value, expiration_unix_millis, request_id,
                deadline_unix_millis, observe_call, before_send, remaining_seconds):
        _require(type(name) is str and 0 < len(name) <= 256 and name.strip() == name,
                 "explicit provider name required")
        self._secret(secret_value, expiration_unix_millis)
        self._preflight(deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
                        before_send=before_send, remaining_seconds=remaining_seconds)
        provider = datamodel_pb2.Provider(metadata=datamodel_pb2.ObjectMeta(
            name=name, workspace=self._workspace), type=self._profile.id,
            profile_workspace=self._workspace, credentials={self._key: secret_value})
        self._set_expiration(provider, expiration_unix_millis)
        request = openshell_pb2.CreateProviderRequest(workspace_scope=self._scope(),
            provider=provider, request_id=request_id)
        try:
            response = self._call("CreateProvider", request,
                deadline_unix_millis=deadline_unix_millis, observe_call=observe_call, mutation=True,
                before_send=before_send, remaining_seconds=remaining_seconds)
        finally:
            request.provider.ClearField("credentials")  # no returned secret DTO
            provider.ClearField("credentials")
        actual = response.provider
        _require(actual.metadata.name == name and actual.metadata.workspace == self._workspace
                 and _uuid(actual.metadata.id) and actual.metadata.resource_version > 0
                 and actual.type == self._profile.id and actual.profile_workspace == self._workspace,
                 "credential Create acknowledgement mismatch; outcome stays pending")
        ownership = EndpointlessProviderOwnership(self._installation, self._client._endpoint,
            self._workspace, name,
            actual.metadata.id, actual.metadata.resource_version, self._profile.id,
            self._pin, self._key, request_id, self._connection_identity)
        _require(self._record_created(ownership) is None,
                 "actual Create acknowledgement is not durably owned; outcome stays pending")
        self._owned(ownership)
        self._remember_publication_secret(secret_value)
        self._last_ownership = ownership
        self._last_publication = self._publication(actual.metadata.id,
            actual.metadata.resource_version, request_id, expiration_unix_millis)
        self._publication_snapshot, self._ownership_snapshot = (
            _snapshot(self._last_publication), _snapshot(ownership))
        self._pending = None
        return ownership

    def publish(self, ownership, *, expected_resource_version, secret_value,
                expiration_unix_millis, request_id, deadline_unix_millis, observe_call=None,
                before_send=None, remaining_seconds=None):
        """Credential-plane refresh via one guarded ID+RV Update, never Create."""
        _require(self._operation_lock.acquire(blocking=False), "credential operation already owned")
        try:
            return self._publish(ownership, expected_resource_version=expected_resource_version,
                secret_value=secret_value, expiration_unix_millis=expiration_unix_millis,
                request_id=request_id, deadline_unix_millis=deadline_unix_millis,
                observe_call=observe_call, before_send=before_send,
                remaining_seconds=remaining_seconds)
        finally:
            self._operation_lock.release()

    def _publish(self, ownership, *, expected_resource_version, secret_value,
                 expiration_unix_millis, request_id, deadline_unix_millis, observe_call,
                 before_send, remaining_seconds):
        self._owned(ownership)
        self._secret(secret_value, expiration_unix_millis)
        _require(type(expected_resource_version) is int and expected_resource_version > 0,
                 "actual current provider resource version required")
        self._preflight(deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
                        remaining_seconds=remaining_seconds)
        # Known legacy name stays EMPTY: an old peer cannot ignore the new
        # precondition then mutate a replacement by name.
        provider = datamodel_pb2.Provider(metadata=datamodel_pb2.ObjectMeta(
            workspace=self._workspace), type=self._profile.id,
            profile_workspace=self._workspace, credentials={self._key: secret_value})
        self._set_expiration(provider, expiration_unix_millis)
        request = openshell_pb2.UpdateProviderRequest(workspace_scope=self._scope(),
            provider=provider, request_id=request_id,
            expected_provider=openshell_pb2.ProviderMutationPrecondition(
                name=ownership.name, id=ownership.provider_id,
                resource_version=expected_resource_version))
        try:
            response = self._call("UpdateProvider", request,
                deadline_unix_millis=deadline_unix_millis, observe_call=observe_call, mutation=True,
                before_send=before_send, remaining_seconds=remaining_seconds)
        finally:
            request.provider.ClearField("credentials")
            provider.ClearField("credentials")
        actual = response.provider
        _require(actual.metadata.id == ownership.provider_id
                 and actual.metadata.name == ownership.name
                 and actual.metadata.workspace == self._workspace
                 and actual.metadata.resource_version > expected_resource_version,
                 "credential Update acknowledgement mismatch; outcome stays pending")
        self._owned(ownership)
        self._remember_publication_secret(secret_value)
        publication = self._publication(actual.metadata.id, actual.metadata.resource_version,
            request_id, expiration_unix_millis)
        self._last_ownership, self._last_publication = ownership, publication
        self._publication_snapshot, self._ownership_snapshot = _snapshot(publication), _snapshot(ownership)
        self._pending = None
        return publication

    def current_publication(self, ownership):
        """Same helper's acknowledged publication; no secret or authorization.

        Actual observation still must match this provider revision atomically
        through the original guarded precondition. Reads never publish/repair.
        """
        self._owned(ownership)
        _require(self._pending is None and ownership is self._last_ownership
                 and type(self._last_publication) is CredentialPublication
                 and _snapshot(ownership) == self._ownership_snapshot
                 and _snapshot(self._last_publication) == self._publication_snapshot,
                 "no acknowledged publication for this exact owned provider")
        return self._last_publication

    def require_current(self, ownership):
        """Protected installer custody only; never a provider read or effect."""
        _current(self._require_current)
        self._owned(ownership)

    def pending_outcome(self):
        """Only this helper's retained nonsecret operation; never implies settlement."""
        return self._pending


def _binding_census_snapshot(census, client, workspace):
    _require(type(census) is tuple and 0 < len(census) <= 32,
             "complete bounded protected binding census required")
    ids, keys, profiles, names, connections, snapshot = set(), set(), set(), set(), set(), []
    for binding in census:
        _require(type(binding) is GuardedCredentialBinding
                 and type(binding.publisher) is EndpointlessCredentialPublisher
                 and type(binding.ownership) is EndpointlessProviderOwnership
                 and type(binding.publication) is CredentialPublication,
                 "actual publisher/Create custody/publication census required")
        publisher, owner, publication = binding.publisher, binding.ownership, binding.publication
        publisher.require_current(owner)
        _require(publisher.current_publication(owner) is publication
                 and owner.gateway_endpoint == client._endpoint and owner.workspace == workspace
                 and publication.provider_id == owner.provider_id
                 and owner.provider_id not in ids and owner.env_key not in keys
                 and owner.profile_id not in profiles and owner.name not in names
                 and type(owner.connection_identity) is str and owner.connection_identity
                 and owner.connection_identity not in connections
                 and type(binding.endpoints) is tuple and 0 < len(binding.endpoints) <= 64
                 and all(type(row) is tuple and len(row) == 3 and type(row[0]) is str
                     and row[0] and not any(char in row[0] for char in "*?[]")
                     and row[1] == 443 and type(row[1]) is int
                     and type(row[2]) is str and row[2].startswith("/")
                     and not any(char in row[2] for char in "*?[]") for row in binding.endpoints)
                 and tuple(sorted(set(binding.endpoints))) == binding.endpoints,
                 "binding census contains stale, duplicate, foreign or nonexact entries")
        ids.add(owner.provider_id)
        keys.add(owner.env_key)
        profiles.add(owner.profile_id)
        names.add(owner.name)
        connections.add(owner.connection_identity)
        snapshot.append((id(publisher), id(owner), id(publication), _snapshot(owner),
                         _snapshot(publication), binding.endpoints))
    return tuple(snapshot)


def _guarded_policy_census(config, census):
    """The SAME typed policy must guard every provider-derived route."""
    expected = {row.ownership.name: row.endpoints for row in census}
    actual = {name: [] for name in expected}
    for rule in config.policy.network_policies.values():
        for endpoint in rule.endpoints:
            provider = endpoint.credential_binding.provider
            _require(not endpoint.provider_credentialed or provider in expected,
                     "unowned provider-derived policy route refuses")
            if not provider:
                continue
            _require(provider in expected and endpoint.require_guarded_exec
                     and not endpoint.allow_uninspected_credentials
                     and endpoint.tls != 1,
                     "every credential route requires current guarded origin")
            ports = tuple(endpoint.ports) if endpoint.ports else (endpoint.port,)
            _require(ports == (443,), "exact HTTPS credential route required")
            actual[provider].append((endpoint.host, 443, endpoint.path or "/"))
    _require(all(tuple(sorted(rows)) == expected[name] for name, rows in actual.items()),
             "complete guarded policy/owned endpoint census differs")


def observe_guarded_credentials(client, sandbox, *, workspace, precondition,
                                ownership, expected_resource_version,
                                deadline_unix_millis, observe_call=None, binding_census=None,
                                remaining_seconds=None):
    """Bind actual provider metadata to the SAME configuration spawn fence.

    All attached provider inputs must be endpointless and explicitly bound.
    Any unsupported/extra provider, old peer or changed tuple is unavailable.
    This does not establish protected installation custody or user authority.
    """
    _require(type(client) is SandboxClient
             and type(precondition) is openshell_pb2.ExecSandboxPrecondition
             and type(ownership) is EndpointlessProviderOwnership,
             "genuine SDK client, precondition and owned provider required")
    original_bytes = precondition.SerializeToString(deterministic=True)
    ownership_bytes = _snapshot(ownership)
    census_snapshot = (None if binding_census is None else
        _binding_census_snapshot(binding_census, client, workspace))
    captured = openshell_pb2.ExecSandboxPrecondition.FromString(original_bytes)
    captured.DiscardUnknownFields()
    _require(captured.SerializeToString(deterministic=True) == original_bytes
             and ownership.gateway_endpoint == client._endpoint and ownership.workspace == workspace
             and type(expected_resource_version) is int and expected_resource_version > 0
             and all(_uuid(value) for value in (
                 captured.sandbox_id, captured.main_process_instance_id,
                 captured.configuration_instance_id, captured.provider_attachment_epoch,
                 captured.process_instance_id))
             and captured.policy_version > 0 and captured.config_revision > 0
             and captured.provider_env_revision > 0 and captured.standalone_process
             and 1 <= captured.timeout_seconds <= 120
             and 0 < captured.deadline_unix_millis - time.time_ns() // 1_000_000
                 <= captured.timeout_seconds * 1000
             and len(captured.policy_hash) == 64
             and len(captured.stdin_sha256) == 64
             and all(char in "0123456789abcdef" for char in captured.policy_hash + captured.stdin_sha256),
             "complete original credential target/precondition required")
    _require(deadline_unix_millis == captured.deadline_unix_millis,
             "credential read must use the original guarded deadline")
    config = client.get_config(sandbox, workspace=workspace,
        deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
        remaining_seconds=remaining_seconds)
    _require(precondition.SerializeToString(deterministic=True) == original_bytes,
             "original credential precondition changed during read")
    _require(_snapshot(ownership) == ownership_bytes,
             "original credential ownership changed during read")
    if binding_census is not None:
        _require(_binding_census_snapshot(binding_census, client, workspace) == census_snapshot,
                 "protected credential census changed during native read")
    config_bytes = config.SerializeToString(deterministic=True)
    detached = type(config).FromString(config_bytes)
    detached.DiscardUnknownFields()
    _require(detached.SerializeToString(deterministic=True) == config_bytes,
             "unsupported credential observation/config fields refuse")
    _require(config.supports_guarded_credential_observation and config.supports_guarded_exec_network
             and config.configuration_admitted
             and config.configuration_instance_id == captured.configuration_instance_id
             and config.version == captured.policy_version and config.policy_hash == captured.policy_hash
             and config.config_revision == captured.config_revision
             and config.provider_env_revision == captured.provider_env_revision
             and config.provider_attachment_epoch == captured.provider_attachment_epoch,
             "credential snapshot differs from the original guarded configuration")
    observed = config.provider_credential_observation
    _require(observed.provider_env_revision == captured.provider_env_revision
             and observed.provider_attachment_epoch == captured.provider_attachment_epoch,
             "same captured provider census revision required")
    if binding_census is None:
        _require(len(observed.bindings) == 1,
                 "one completely covered endpointless credential binding required")
        item = observed.bindings[0]
    else:
        _guarded_policy_census(config, binding_census)
        expected = {(row.ownership.provider_id, row.ownership.env_key): row for row in binding_census}
        _require(len(observed.bindings) == len(expected), "partial or extra native credential census refuses")
        seen, selected = set(), None
        for actual in observed.bindings:
            key = (actual.provider_id, actual.env_key)
            _require(key in expected and key not in seen, "unknown or duplicate native credential refuses")
            seen.add(key)
            binding = expected[key]
            owner, publication = binding.ownership, binding.publication
            _require(0 < len(actual.profile_proto) <= 65536, "actual bounded profile metadata required")
            profile = openshell_pb2.ProviderProfile.FromString(actual.profile_proto)
            binding.publisher._validate_profile(profile)
            _require(actual.provider == owner.name and actual.resource_version == publication.resource_version
                     and actual.provider_type == owner.profile_id and actual.profile_workspace == workspace
                     and actual.profile_resource_version > 0
                     and profile.scope == "workspace" and profile.id == actual.provider_type
                     and profile.resource_version == actual.profile_resource_version
                     and actual.credential_identity == owner.provider_id + ":" + owner.env_key
                     and actual.HasField("expiration_time")
                     and actual.expiration_time.ToMilliseconds() == publication.expiration_unix_millis
                     and tuple(sorted((row.host, row.port, row.path) for row in actual.endpoints)) == binding.endpoints,
                     "native credential census differs from actual owned publications")
            if owner is ownership:
                _require(publication.resource_version == expected_resource_version,
                         "selected publication revision differs")
                selected = actual
        _require(seen == set(expected) and selected is not None,
                 "selected actual owned binding missing from complete census")
        item = selected
    _require(0 < len(item.profile_proto) <= 65536,
             "same-snapshot actual provider profile metadata required")
    actual_profile = openshell_pb2.ProviderProfile.FromString(item.profile_proto)
    _require(item.provider == ownership.name and item.provider_id == ownership.provider_id
             and item.resource_version == expected_resource_version
             and item.provider_type == ownership.profile_id
             and item.profile_workspace == ownership.workspace and item.profile_resource_version > 0
             and profile_sha256(actual_profile) == ownership.profile_sha256
             and actual_profile.id == item.provider_type
             and actual_profile.resource_version == item.profile_resource_version
             and item.env_key == ownership.env_key
             and item.credential_identity == ownership.provider_id + ":" + ownership.env_key
             and item.HasField("expiration_time")
             and item.expiration_time.ToMilliseconds() >= captured.deadline_unix_millis,
             "actual provider identity, revision, credential or expiration differs")
    return GuardedCredentialObservation(item.provider_id, item.resource_version,
        observed.provider_env_revision, observed.provider_attachment_epoch,
        item.credential_identity, item.env_key,
        tuple(sorted((row.host, row.port, row.path) for row in item.endpoints)),
        item.expiration_time.ToMilliseconds(),
        hashlib.sha256(captured.SerializeToString(deterministic=True)).hexdigest())
