"""Approval authority registry for provenance attestations.

Content digests prove immutability and reference closure; this module proves
that the author is a registered reviewer/tool authorized for the attestation
role and scope. An empty registry grants no authority.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from kb_common import KBError, canonical_json, deep_freeze, jcs_sha256
from kb_trust import normalize_scope, scope_covers

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_AUTHORITIES = ROOT / "schemas" / "common" / "provenance-authorities.toml"
ROLES = {"review", "test", "proof"}
ACTOR_KINDS = {"human", "tool"}


class AuthorityError(KBError):
    """Malformed authority registry or authority mismatch."""


def _normalize_name(name: str) -> str:
    return " ".join(name.casefold().split())


@dataclass(frozen=True)
class Authority:
    id: str
    name: str
    kind: str
    roles: frozenset[str]
    scope: Mapping[str, Any]

    @property
    def normalized_name(self) -> str:
        return _normalize_name(self.name)


@dataclass(frozen=True)
class AuthorityRegistry:
    registry_version: str
    registry_sha256: str
    authorities: Mapping[str, Authority]

    @classmethod
    def from_document(cls, document: Mapping[str, Any]) -> "AuthorityRegistry":
        if not isinstance(document, Mapping):
            raise AuthorityError("authority registry document must be an object")
        if document.get("schema_version") != 1:
            raise AuthorityError("unsupported authority registry schema_version")
        version = document.get("registry_version")
        if not isinstance(version, str) or not version:
            raise AuthorityError("authority registry_version is required")
        raw_authorities = document.get("authorities", [])
        if not isinstance(raw_authorities, list):
            raise AuthorityError("authorities must be a list")
        authorities: dict[str, Authority] = {}
        names: set[str] = set()
        for raw in raw_authorities:
            if not isinstance(raw, Mapping):
                raise AuthorityError("authority entry must be an object")
            ident = raw.get("id")
            name = raw.get("name")
            kind = raw.get("kind")
            roles = raw.get("roles")
            if not isinstance(ident, str) or not ident or any(c.isspace() for c in ident):
                raise AuthorityError("authority id must be a non-empty identifier")
            if not isinstance(name, str) or not name.strip():
                raise AuthorityError(f"authority {ident}: name is required")
            if kind not in ACTOR_KINDS:
                raise AuthorityError(f"authority {ident}: kind must be human or tool")
            if not isinstance(roles, list) or not roles or any(role not in ROLES for role in roles):
                raise AuthorityError(f"authority {ident}: roles must be a non-empty subset of {sorted(ROLES)}")
            if len(set(roles)) != len(roles):
                raise AuthorityError(f"authority {ident}: duplicate roles")
            scope_raw = raw.get("scope", {})
            try:
                scope = normalize_scope(scope_raw)
            except KBError as exc:
                raise AuthorityError(f"authority {ident}: invalid scope: {exc}") from exc
            # Store the normalized applicability dict as canonical, immutable data.
            from kb_trust import scope_to_applicability

            scope_dict = scope_to_applicability(scope)
            if ident in authorities:
                raise AuthorityError(f"duplicate authority id {ident}")
            normalized = _normalize_name(name)
            if normalized in names:
                raise AuthorityError(f"duplicate authority name {name!r}")
            names.add(normalized)
            authorities[ident] = Authority(
                id=ident,
                name=name,
                kind=kind,
                roles=frozenset(roles),
                scope=deep_freeze(scope_dict),
            )
        frozen_document = deep_freeze(document)
        # Sorting authorities via canonical JSON gives a deterministic digest
        # independent of TOML table order.
        digest = jcs_sha256(
            {
                "schema_version": document["schema_version"],
                "registry_version": version,
                "authorities": sorted(list(raw_authorities), key=canonical_json),
            }
        )
        return cls(
            registry_version=version,
            registry_sha256=digest,
            authorities=MappingProxyType(authorities),
        )

    def authorize(
        self,
        *,
        authority_id: Any,
        name: Any,
        kind: Any,
        role: str,
        scope: Mapping[str, Any],
    ) -> Authority:
        if not isinstance(authority_id, str) or authority_id not in self.authorities:
            raise AuthorityError("attestation author is not a registered authority")
        authority = self.authorities[authority_id]
        if not isinstance(name, str) or authority.normalized_name != _normalize_name(name):
            raise AuthorityError("attestation author name does not match registered authority")
        if kind != authority.kind:
            raise AuthorityError("attestation author kind does not match registered authority")
        if role not in authority.roles:
            raise AuthorityError(f"authority {authority_id} is not authorized for role {role!r}")
        try:
            authorized_scope = normalize_scope(dict(authority.scope))
            requested = normalize_scope(scope)
        except KBError as exc:
            raise AuthorityError(f"invalid approval scope: {exc}") from exc
        if not scope_covers(authorized_scope, requested):
            raise AuthorityError("attestation scope exceeds registered authority approval scope")
        return authority


def load_authority_registry(path: Path = DEFAULT_AUTHORITIES) -> AuthorityRegistry:
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise AuthorityError(f"cannot load authority registry: {exc}") from exc
    return AuthorityRegistry.from_document(document)
