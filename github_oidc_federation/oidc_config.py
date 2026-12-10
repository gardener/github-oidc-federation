import asyncio
import collections.abc
import enum
import logging

import aiohttp.web
import dacite
import yaml
import async_lru

import github_oidc_federation.github_api as github_api
import github_oidc_federation.models as models

logger = logging.getLogger(__name__)


async def retrieve_oidc_federation_config(
    token_request: models.TokenRequest,
    credentials: collections.abc.Sequence[models.GitHubAppCredentials],
) -> list[models.OidcFederationEntry]:
    credential = github_api.find_credential(token_request.repo_url, credentials)
    if credential is None:
        raise aiohttp.web.HTTPInternalServerError(
            reason=f'No matching GitHub App credentials for {token_request.repo_url}',
        )
    try:
        oidc_federation_config = await asyncio.wait_for(
            _fetch_and_parse_oidc_config(
                token_request.repo_url,
                token_request.host,
                credential,
            ),
            timeout=30.0,
        )
    except asyncio.TimeoutError:
        raise aiohttp.web.HTTPServiceUnavailable(
            reason='Timed out fetching oidc-federation-config',
        )

    allowed_issuers = {entry.issuer for entry in oidc_federation_config}
    if token_request.issuer not in allowed_issuers:
        raise aiohttp.web.HTTPForbidden(
            reason=f'The issuer {token_request.issuer} is not supported',
        )

    return oidc_federation_config


@async_lru.alru_cache(maxsize=32768, ttl=60 * 15)  # 15 minutes
async def _fetch_and_parse_oidc_config(
    repo_url: str,
    host: str,
    credential: models.GitHubAppCredentials,
) -> list[models.OidcFederationEntry]:
    logger.info(f'Fetching oidc-federation-config for {repo_url}')
    raw = await github_api.fetch_raw_oidc_config(repo_url, host, credential)
    return _parse_raw_oidc_config(raw)


def clear_config_cache() -> None:
    _fetch_and_parse_oidc_config.cache_clear()


def find_matching_entry(
    token_request: models.TokenRequest,
    oidc_federation_config: list[models.OidcFederationEntry],
    claims: dict,
    is_authorized: collections.abc.Callable[
        ['models.TokenRequest', 'models.OidcFederationEntry', dict], bool
    ],
) -> models.OidcFederationEntry:
    claims_matched = False
    for entry in oidc_federation_config:
        if entry.issuer != token_request.issuer:
            continue
        matched_principal = _entry_matches_claims(entry, claims)
        if matched_principal is not None:
            claims_matched = True
            if is_authorized(token_request, entry, matched_principal):
                return entry
    if claims_matched:
        raise aiohttp.web.HTTPForbidden(
            reason=(
                'The requested scope and/or permissions are not granted in the oidc-federation '
                f'cfg in "{token_request.repo_url}". Access not allowed'
            ),
        )
    raise aiohttp.web.HTTPForbidden(
        reason=(
            f'No matching entry found in the oidc-federation cfg in "{token_request.repo_url}". '
            'Access not allowed'
        ),
    )


def _entry_matches_claims(entry: models.OidcFederationEntry, claims: dict) -> dict | None:
    """Return the matching principal dict (``{}`` for a subject-only match), or
    ``None`` when the entry does not match the claims."""
    if entry.subject and entry.subject != claims.get('sub'):
        return None

    if entry.principals:
        for principal in entry.principals:
            if principal.items() <= claims.items():
                return principal
        return None
    return {}


def _parse_raw_oidc_config(oidc_federation_raw: str) -> list[models.OidcFederationEntry]:
    try:
        oidc_federation_config = [
            _entry_from_dict(oidc_federation_entry)
            for oidc_federation_entry in yaml.safe_load(oidc_federation_raw)
        ]
    except Exception as e:
        logger.error(e)
        raise aiohttp.web.HTTPInternalServerError(
            reason='Failed to parse oidc-federation cfg',
        )
    return oidc_federation_config


# Fields derived internally (e.g. from the `repositories: all` scalar) that a
# config author must not set directly — doing so would hide an org-wide opt-in
# from a reviewer scanning for the documented `repositories: all` form.
_INTERNAL_ONLY_FIELDS = frozenset({'repositories_all'})


def _entry_from_dict(oidc_federation_entry: dict) -> models.OidcFederationEntry:
    if not isinstance(oidc_federation_entry, dict):
        raise ValueError(
            f'oidc-federation entry must be a mapping, got {type(oidc_federation_entry)}'
        )
    forbidden = oidc_federation_entry.keys() & _INTERNAL_ONLY_FIELDS
    if forbidden:
        raise ValueError(
            f'oidc-federation entry must not set internal field(s): {sorted(forbidden)}'
        )
    return dacite.from_dict(
        data_class=models.OidcFederationEntry,
        data=oidc_federation_entry,
        config=dacite.Config(cast=[enum.Enum]),
    )
