# SPDX-License-Identifier: Apache-2.0
"""Same-configuration model/MCP provider correspondence, never admission.

All custody comes from the existing protected explicit Create owners. This
module never discovers a credential, configures/renews a signer, changes policy
or calls ordinary ProviderBootstrap.current() inside a BODY.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import threading
from urllib.parse import urlsplit

from ._proto import openshell_pb2 as pb
from .guarded_credentials import (
    EndpointlessCredentialPublisher, EndpointlessProviderOwnership,
    GuardedCredentialBinding, _binding_census_snapshot, _require, _snapshot, _uuid,
)
from .provider_bootstrap import (
    ProviderBootstrap, ProviderOwnership, _check_profile, _config_hash, profile_sha256,
)
from .sandbox import SandboxClient


@dataclass(frozen=True)
class StaticModelPublication:
    """Actual ID/RV Update ACK; the original static source declares NO expiry."""

    provider_id: str
    resource_version: int
    request_id: str


@dataclass(frozen=True)
class StaticModelProviderObservation:
    """Explicit operator's actual existing-object read; not publication/settlement."""

    ownership: EndpointlessProviderOwnership
    resource_version: int


def static_model_bearer_profile(*, profile_id, env_key):
    """Explicit operator metadata only; no import, Create, key lookup or TTL.

    The existing fixed governed NIM helper consumes NVIDIA_API_KEY. A caller
    cannot select another ambient key or the stock profile's broader routes.
    """
    _require(type(profile_id) is str and 0 < len(profile_id) <= 128
             and profile_id.isascii() and profile_id[0].isalnum()
             and all(char.isalnum() or char in "-_" for char in profile_id)
             and env_key == "NVIDIA_API_KEY", "actual fixed model helper/profile key required")
    profile = pb.ProviderProfile(id=profile_id, display_name="Guarded NIM bearer",
        description="Explicit static model credential; original BODY controls permission",
        category=pb.PROVIDER_PROFILE_CATEGORY_INFERENCE, inference_capable=True)
    profile.credentials.add(name="api_key", env_vars=[env_key], required=True,
                            auth_style="bearer", header_name="authorization")
    return profile, profile_sha256(profile)


def static_litellm_bearer_profile(*, profile_id):
    """Explicit outside installer DATA for the fixed headerless LiteLLM role.

    No secret, ambient key, endpoint/alias discovery, TTL or token grant. The
    normal broker uses actual policy-bound static routes and its own resolver;
    the workload receives neither the key nor a placeholder/header for it.
    """
    _require(type(profile_id) is str and 0 < len(profile_id) <= 128
             and profile_id.isascii() and profile_id[0].isalnum()
             and all(char.isalnum() or char in "-_" for char in profile_id),
             "explicit LiteLLM profile ID required")
    profile = pb.ProviderProfile(id=profile_id, display_name="Guarded headerless LiteLLM bearer",
        description="Outside-workload static LiteLLM credential; original BODY controls permission",
        category=pb.PROVIDER_PROFILE_CATEGORY_INFERENCE, inference_capable=True)
    profile.credentials.add(name="api_key", env_vars=["LITELLM_API_KEY"], required=True,
        auth_style="headerless_static_bearer", header_name="authorization")
    return profile, profile_sha256(profile)


class StaticModelBearerPublisher(EndpointlessCredentialPublisher):
    """Explicit owned native static MODEL provider, distinct from MCP OAuth.

    The genuine keychain source has no declared expiry or version. No synthetic
    timestamp is persisted or inferred from a BODY. C must revalidate its real
    authenticated backend/registration/keychain source before each publication
    and effect; this source does not issue a lifetime or availability grant.
    """

    def __init__(self, *, require_operator_current, **kwargs):
        _require(callable(require_operator_current), "actual explicit installer operator guard required")
        self._operator_current = require_operator_current
        self._published_key_pin = None
        super().__init__(**kwargs)

    def _operator(self):
        _require(self._operator_current() is None, "explicit current installer operation required")

    def _call(self, method, request, *, deadline_unix_millis, observe_call=None, mutation=False,
              before_send=None, remaining_seconds=None):
        original = before_send
        def operator_before_send():
            self._operator()
            return None if original is None else original()
        return super()._call(method, request, deadline_unix_millis=deadline_unix_millis,
            observe_call=observe_call, mutation=mutation,
            before_send=operator_before_send if mutation else original,
            remaining_seconds=remaining_seconds)

    def _validate_profile(self, profile):
        super()._validate_profile(profile)
        _require(profile.inference_capable and profile.category == pb.PROVIDER_PROFILE_CATEGORY_INFERENCE
                 and self._key == "NVIDIA_API_KEY" and not profile.discovery.SerializeToString(),
                 "actual endpointless static model profile required")

    def _secret(self, value, expiration):
        _require(type(value) is str and 0 < len(value.encode()) <= 8192
                 and value.isascii() and all(33 <= ord(char) <= 126 for char in value)
                 and expiration is None, "actual static model key with NO declared expiry required")

    def _set_expiration(self, provider, expiration):
        _require(expiration is None and not provider.credential_expiration_times,
                 "a static source cannot manufacture credential expiry")

    def _publication(self, provider_id, resource_version, request_id, expiration):
        _require(expiration is None, "static publication has no source expiry")
        return StaticModelPublication(provider_id, resource_version, request_id)

    def _remember_publication_secret(self, value):
        # Private in-memory equality only, committed AFTER the actual ACK and
        # protected Create custody. Never a secret version or portable receipt.
        self._published_key_pin = hashlib.sha256(value.encode("ascii")).digest()

    def create(self, name, *, secret_value, request_id, deadline_unix_millis, observe_call=None):
        self._operator()
        return super().create(name, secret_value=secret_value, expiration_unix_millis=None,
            request_id=request_id, deadline_unix_millis=deadline_unix_millis, observe_call=observe_call)

    def publish(self, ownership, *, expected_resource_version, secret_value, request_id,
                deadline_unix_millis, observe_call=None, before_send=None, remaining_seconds=None):
        self._operator()
        return super().publish(ownership, expected_resource_version=expected_resource_version,
            secret_value=secret_value, expiration_unix_millis=None, request_id=request_id,
            deadline_unix_millis=deadline_unix_millis, observe_call=observe_call,
            before_send=before_send, remaining_seconds=remaining_seconds)

    def current_publication(self, ownership):
        self.require_current(ownership)
        _require(self._pending is None and ownership is self._last_ownership
                 and type(self._last_publication) is StaticModelPublication
                 and type(self._published_key_pin) is bytes and len(self._published_key_pin) == 32
                 and _snapshot(ownership) == self._ownership_snapshot
                 and _snapshot(self._last_publication) == self._publication_snapshot,
                 "actual static model ACK/custody changed or remains pending")
        return self._last_publication

    def require_value_current(self, ownership, publication, value):
        """Compare a real outside source read to the already published value.

        A restart loses this ephemeral comparison and refuses until an explicit
        installer republishes. No BODY recovery/Update/version is manufactured.
        """
        self._secret(value, None)
        _require(self.current_publication(ownership) is publication
                 and hmac.compare_digest(hashlib.sha256(value.encode("ascii")).digest(),
                                         self._published_key_pin),
                 "actual static source differs from the retained native publication")

    def observe_operator_current(self, ownership, *, deadline_unix_millis, observe_call=None):
        """Explicit installer diagnostic, never called by BODY or clears pending.

        A same-name replacement cannot satisfy original Create custody. Reading
        a changed RV never proves a lost publication applied and never adopts it.
        """
        self._operator()
        self.require_current(ownership)
        self._preflight(deadline_unix_millis=deadline_unix_millis, observe_call=observe_call)
        response = self._call("GetProvider", pb.GetProviderRequest(
            name=ownership.name, workspace_scope=self._scope()),
            deadline_unix_millis=deadline_unix_millis, observe_call=observe_call)
        provider = response.provider
        _require(provider.metadata.id == ownership.provider_id
                 and provider.metadata.name == ownership.name
                 and provider.metadata.workspace == ownership.workspace
                 and provider.metadata.resource_version >= ownership.resource_version
                 and not provider.metadata.HasField("deletion_time")
                 and provider.type == ownership.profile_id
                 and provider.profile_workspace == ownership.workspace
                 and _config_hash(provider.config) == _config_hash({}),
                 "original owned static model provider/profile/config changed")
        self.require_current(ownership)
        self._operator()
        return StaticModelProviderObservation(ownership, provider.metadata.resource_version)


class StaticLitellmBearerPublisher(StaticModelBearerPublisher):
    """Separate closed static issuer role, never a NIM alias or dynamic grant.

    Existing protected explicit Create/Update and source/ACK/value custody are
    inherited unchanged. Only actual outside installer operations may use it;
    the model-only BODY observer remains read-only and does not publish.
    """

    def _credential_auth_style(self):
        return "headerless_static_bearer"

    def _validate_profile(self, profile):
        EndpointlessCredentialPublisher._validate_profile(self, profile)
        _require(profile.inference_capable and profile.category == pb.PROVIDER_PROFILE_CATEGORY_INFERENCE
                 and self._key == "LITELLM_API_KEY" and not profile.discovery.SerializeToString(),
                 "actual endpointless headerless LiteLLM static model profile required")


@dataclass(frozen=True)
class GuardedStaticModelBinding:
    publisher: StaticModelBearerPublisher
    ownership: EndpointlessProviderOwnership
    publication: StaticModelPublication
    endpoints: tuple[tuple[str, int, str], ...]


@dataclass(frozen=True)
class GuardedSigningModelBinding:
    bootstrap: ProviderBootstrap
    ownership: ProviderOwnership
    endpoints: tuple[tuple[str, int, str], ...]


@dataclass(frozen=True)
class GuardedProviderUnionObservation:
    """Immutable actual native DATA only; no owner/Policy/Run permission."""

    config_bytes: bytes
    precondition_bytes: bytes


def _endpoints(rows):
    _require(type(rows) is tuple and 0 < len(rows) <= 64
             and tuple(sorted(set(rows))) == rows
             and all(type(row) is tuple and len(row) == 3 and type(row[0]) is str and row[0]
                 and type(row[1]) is int and row[1] == 443
                 and type(row[2]) is str and row[2].startswith("/")
                 and not any(char in row[0] + row[2] for char in "*?[]") for row in rows),
             "exact complete owned model/provider endpoints required")
    return rows


def _census_snapshot(client, workspace, mcp, models, signing):
    _require(type(mcp) is tuple and type(models) is tuple and type(signing) is tuple
             and (models or signing) and len(mcp) + len(models) + len(signing) <= 32,
             "complete typed mixed model/MCP ownership census required")
    snapshots = []
    if mcp:
        snapshots.append(("mcp", _binding_census_snapshot(mcp, client, workspace)))
    ids, names, keys = set(), set(), set()
    expected = {}
    for item in mcp + models + signing:
        _endpoints(item.endpoints)
        if type(item) is GuardedCredentialBinding:
            owner = item.ownership
            role, profile, config_pin = "mcp", item.publisher._profile, _config_hash({})
            item_keys = (owner.env_key,)
        elif type(item) is GuardedStaticModelBinding:
            _require(type(item.publisher) in (StaticModelBearerPublisher, StaticLitellmBearerPublisher)
                     and type(item.ownership) is EndpointlessProviderOwnership
                     and type(item.publication) is StaticModelPublication,
                     "actual static model Create/publication owner required")
            if type(item.publisher) is StaticLitellmBearerPublisher:
                _require(all(point[2] == "/v1/chat/completions" for point in item.endpoints),
                         "exact original LiteLLM completion routes required")
            owner = item.ownership
            item.publisher.require_current(owner)
            _require(item.publisher.current_publication(owner) is item.publication,
                     "static model source-issued ACK changed")
            _require(owner.gateway_endpoint == client._endpoint,
                     "static model belongs to another actual gateway")
            role, profile, config_pin = "static_model", item.publisher._profile, _config_hash({})
            item_keys = (owner.env_key,)
            snapshots.append((role, id(item.publisher), id(owner), id(item.publication),
                              _snapshot(owner), _snapshot(item.publication), item.endpoints))
        elif type(item) is GuardedSigningModelBinding:
            _require(type(item.bootstrap) is ProviderBootstrap and type(item.ownership) is ProviderOwnership,
                     "actual signer Bootstrap/Create owner required")
            bootstrap, owner = item.bootstrap, item.ownership
            # Existing protected custody only. Ordinary current()/refresh_status
            # would use a different RPC/deadline and cannot supply this snapshot.
            bootstrap._check_current()
            bootstrap._owned(owner)
            _require(bootstrap._unknown is None and not bootstrap._attempt_lock.locked(),
                     "signer operation remains unsettled or concurrently owned")
            authority = urlsplit(owner.gateway_url)
            _require(authority.scheme == "https" and authority.netloc == client._endpoint
                     and authority.path in ("", "/") and not authority.query and not authority.fragment,
                     "signer belongs to another actual gateway")
            profile = bootstrap._profile
            _check_profile(profile, owner.profile_sha256)
            role, config_pin = "signing", owner.config_sha256
            item_keys = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
            snapshots.append((role, id(bootstrap), id(owner), _snapshot(owner), item.endpoints))
        else:
            _require(False, "unknown mixed provider ownership type")
        _require(owner.workspace == workspace and owner.provider_id not in ids
                 and owner.name not in names and all(key not in keys for key in item_keys),
                 "duplicate, foreign or colliding mixed provider ownership")
        ids.add(owner.provider_id)
        names.add(owner.name)
        keys.update(item_keys)
        for key in item_keys:
            expected[owner.provider_id, key] = (role, item, owner, profile, config_pin)
    return tuple(snapshots), expected


def observe_guarded_provider_union(client, sandbox, *, workspace, precondition,
                                    mcp_bindings, static_models, signing_models,
                                    deadline_unix_millis, remaining_seconds, observe_call=None,
                                    call_on_owner=None):
    """ONE same native read of ALL actual model/MCP records, never effects.

    The independent C whole-Policy/ceiling/model/MCP owner must validate the
    returned immutable configuration against every original graph/requirement.
    Neither this SDK census nor supplied endpoint tuples establish that source.
    """
    _require(type(mcp_bindings) is tuple and bool(mcp_bindings),
             "complete typed mixed model/MCP ownership census required")
    return _observe_guarded_providers(client, sandbox, workspace=workspace,
        precondition=precondition, mcp_bindings=mcp_bindings, static_models=static_models,
        signing_models=signing_models, deadline_unix_millis=deadline_unix_millis,
        remaining_seconds=remaining_seconds, observe_call=observe_call,
        call_on_owner=call_on_owner)


def observe_guarded_model_providers(client, sandbox, *, workspace, precondition,
                                     static_models, signing_models,
                                     deadline_unix_millis, remaining_seconds, observe_call=None,
                                     call_on_owner=None):
    """ONE same native read of a complete model-only provider census.

    Each row must retain its genuine explicit Create/publication owner. This
    entrypoint accepts no MCP row or substitute credential owner. It invokes
    the same SDK-owned custody, native fence, key and route checks as the
    mixed observer, including the complete attached native record census.
    Returned immutable configuration/precondition bytes remain DATA: C must
    independently prove the original Policy, HostCeiling, image/helper and
    current Run, and native enforcement must cover the actual guarded effect.
    """
    _require(type(static_models) is tuple and type(signing_models) is tuple
             and (static_models or signing_models)
             and all(type(item) is GuardedStaticModelBinding for item in static_models)
             and all(type(item) is GuardedSigningModelBinding for item in signing_models),
             "complete typed model-only provider ownership census required")
    return _observe_guarded_providers(client, sandbox, workspace=workspace,
        precondition=precondition, mcp_bindings=(), static_models=static_models,
        signing_models=signing_models, deadline_unix_millis=deadline_unix_millis,
        remaining_seconds=remaining_seconds, observe_call=observe_call,
        call_on_owner=call_on_owner)


def _observe_guarded_providers(client, sandbox, *, workspace, precondition,
                                mcp_bindings, static_models, signing_models,
                                deadline_unix_millis, remaining_seconds, observe_call,
                                call_on_owner):
    # Only the two code-owned entrypoints supply these role tuples. Custody
    # below is always evaluated by the SDK operation itself; call_on_owner
    # dispatches that exact operation, never substitutes a supplied snapshot.
    _require(type(client) is SandboxClient and type(precondition) is pb.ExecSandboxPrecondition
             and callable(remaining_seconds), "actual original SDK/precondition/BODY cap required")
    reader = client.get_config
    _require(getattr(reader, "__self__", None) is client
             and getattr(reader, "__func__", None) is SandboxClient.get_config,
             "actual supported bound SDK configuration reader required")
    raw = precondition.SerializeToString(deterministic=True)
    captured = pb.ExecSandboxPrecondition.FromString(raw)
    captured.DiscardUnknownFields()
    _require(captured.SerializeToString(deterministic=True) == raw
             and deadline_unix_millis == captured.deadline_unix_millis
             and all(_uuid(value) for value in (captured.sandbox_id, captured.main_process_instance_id,
                 captured.configuration_instance_id, captured.provider_attachment_epoch,
                 captured.process_instance_id))
             and captured.policy_version > 0 and captured.config_revision > 0
             and captured.provider_env_revision > 0 and captured.standalone_process
             and 1 <= captured.timeout_seconds <= 120,
             "complete unchanged original mixed native precondition required")
    _require(call_on_owner is None or callable(call_on_owner), "actual original custody dispatcher required")
    def capture_custody():
        completed, once = [], threading.Lock()
        def operation():
            _require(once.acquire(blocking=False),
                     "original custody operation may execute only once")
            result = _census_snapshot(client, workspace, mcp_bindings, static_models, signing_models)
            completed.append(result)
            return result
        # Dispatch only this actual SDK operation. A bridge returning detached
        # or supplied DATA cannot stand in for executed durable-owner checks.
        result = operation() if call_on_owner is None else call_on_owner(operation)
        _require(len(completed) == 1 and result is completed[0],
                 "owner dispatcher must retain the actual SDK custody result")
        return completed[0]
    before, expected = capture_custody()
    config = reader(sandbox, workspace=workspace, deadline_unix_millis=deadline_unix_millis,
                               observe_call=observe_call, remaining_seconds=remaining_seconds)
    _require(precondition.SerializeToString(deterministic=True) == raw and client.get_config == reader,
             "original mixed precondition changed during read")
    after, current = capture_custody()
    _require(before == after and set(expected) == set(current), "actual mixed owners changed during read")
    encoded = config.SerializeToString(deterministic=True)
    detached = type(config).FromString(encoded)
    detached.DiscardUnknownFields()
    _require(detached.SerializeToString(deterministic=True) == encoded
             and config.supports_guarded_provider_credential_observation
             and config.supports_guarded_exec and config.supports_guarded_exec_network
             and config.configuration_admitted and not config.configuration_error
             and config.workspace == workspace and config.HasField("policy")
             and not config.HasField("guarded_exec_bootstrap")
             and config.version == captured.policy_version and config.policy_hash == captured.policy_hash
             and config.config_revision == captured.config_revision
             and config.provider_env_revision == captured.provider_env_revision
             and config.configuration_instance_id == captured.configuration_instance_id
             and config.provider_attachment_epoch == captured.provider_attachment_epoch,
             "actual mixed configuration is unsupported or differs from original atomic fence")
    observed = config.guarded_provider_credential_observation
    _require(observed.provider_env_revision == captured.provider_env_revision
             and observed.provider_attachment_epoch == captured.provider_attachment_epoch
             and len(observed.bindings) == len(expected), "partial or extra mixed key census refuses")
    seen, refresh_epochs = set(), {}
    for row in observed.bindings:
        key = (row.provider_id, row.env_key)
        _require(key in expected and key not in seen, "unknown or duplicate mixed key refuses")
        seen.add(key)
        role, item, owner, profile, config_pin = expected[key]
        _require(0 < len(row.profile_proto) <= 65536, "actual bounded native profile required")
        actual_profile = pb.ProviderProfile.FromString(row.profile_proto)
        _require(row.provider == owner.name and row.resource_version >= owner.resource_version
                 and row.provider_type == profile.id and row.profile_workspace == workspace
                 and row.profile_resource_version > 0 and actual_profile.scope == "workspace"
                 and actual_profile.id == profile.id
                 and actual_profile.resource_version == row.profile_resource_version
                 and profile_sha256(actual_profile) == owner.profile_sha256
                 and row.provider_config_sha256 == config_pin
                 and tuple(sorted((point.host, point.port, point.path) for point in row.endpoints)) == item.endpoints,
                 "actual mixed native profile/config/identity/endpoints differ from protected custody")
        if role == "signing":
            _check_profile(actual_profile, owner.profile_sha256)
            _require(not row.credential_identity and _uuid(row.refresh_authorization_epoch)
                     and row.HasField("expiration_time")
                     and row.expiration_time.ToMilliseconds() >= captured.deadline_unix_millis,
                     "real signing authorization/credential expiry required, never a resolver handle")
            previous = refresh_epochs.setdefault(owner.provider_id, row.refresh_authorization_epoch)
            _require(previous == row.refresh_authorization_epoch, "signer sibling authorization epochs differ")
        else:
            _require(row.resource_version == item.publication.resource_version
                     and row.credential_identity == owner.provider_id + ":" + owner.env_key
                     and not row.refresh_authorization_epoch,
                     "actual bearer publication identity/revision changed")
            if role == "mcp":
                _require(row.HasField("expiration_time")
                         and row.expiration_time.ToMilliseconds() == item.publication.expiration_unix_millis
                         and item.publication.expiration_unix_millis >= captured.deadline_unix_millis,
                         "actual expiring MCP source does not cover original BODY")
            else:
                _require(not row.HasField("expiration_time"),
                         "static model source has no declared expiry; none may be fabricated")
    _require(seen == set(expected), "complete mixed native record/key set differs")
    # This proves native credential routes only. C's typed whole-Policy union
    # separately checks ALL model/MCP routes, operations, binaries and ceilings.
    routes = {item.ownership.name: item.endpoints for item in mcp_bindings + static_models + signing_models}
    actual_routes = {name: [] for name in routes}
    for rule in config.policy.network_policies.values():
        for point in rule.endpoints:
            name = point.credential_binding.provider
            _require(not point.provider_credentialed or name in routes,
                     "unknown provider-derived route refuses")
            if name:
                _require(name in routes and point.require_guarded_exec
                         and not point.allow_uninspected_credentials and point.tls != 1
                         and tuple(point.ports or (point.port,)) == (443,),
                         "every mixed credential route requires exact guarded HTTPS")
                actual_routes[name].append((point.host, 443, point.path or "/"))
    _require(all(tuple(sorted(value)) == routes[name] for name, value in actual_routes.items()),
             "complete actual mixed credential route census differs")
    return GuardedProviderUnionObservation(encoded, raw)
