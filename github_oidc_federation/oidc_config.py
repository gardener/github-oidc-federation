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

# Upper bound on the org-authored config we are willing to parse. Real configs
# are a few KB (the live config has ~100 entries); anything larger is treated
# as hostile and rejected before the YAML parser runs.
_MAX_CONFIG_BYTES = 256 * 1024


class _SafeConfigLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        # An alias node (`*ref`) is composed when the current event is an
        # AliasEvent. Reject it before PyYAML expands the referenced subtree.
        if self.check_event(yaml.events.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(
                None,
                None,
                'YAML aliases are not allowed in oidc-federation config',
                event.start_mark,
            )
        return super().compose_node(parent, index)

    def flatten_mapping(self, node):
        # PyYAML resolves `<<:` merge keys structurally here (before any
        # merge-tag constructor runs), so this is the only place that catches
        # both the aliased (`<<: *x`) and inline (`<<: {...}`) merge forms.
        for key_node, _ in node.value:
            if getattr(key_node, 'tag', None) == 'tag:yaml.org,2002:merge':
                raise yaml.constructor.ConstructorError(
                    None,
                    None,
                    'YAML merge keys (<<:) are not allowed in oidc-federation config',
                    key_node.start_mark,
                )
        return super().flatten_mapping(node)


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
        ['models.TokenRequest', 'models.OidcFederationEntry'], bool
    ],
) -> models.OidcFederationEntry:
    claims_matched = False
    for entry in oidc_federation_config:
        if entry.issuer == token_request.issuer and _entry_matches_claims(entry, claims):
            claims_matched = True
            if is_authorized(token_request, entry):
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


def _entry_matches_claims(entry: models.OidcFederationEntry, claims: dict) -> bool:
    if entry.subject and entry.subject != claims.get('sub'):
        return False

    if entry.principals:
        return any(principal.items() <= claims.items() for principal in entry.principals)
    return True


def _parse_raw_oidc_config(oidc_federation_raw: str) -> list[models.OidcFederationEntry]:
    if len(oidc_federation_raw.encode('utf-8')) > _MAX_CONFIG_BYTES:
        logger.error(f'oidc-federation config exceeds {_MAX_CONFIG_BYTES} bytes; refusing to parse')
        raise aiohttp.web.HTTPInternalServerError(
            reason='Failed to parse oidc-federation cfg',
        )

    try:
        # _SafeConfigLoader subclasses yaml.SafeLoader (no arbitrary object
        # construction) and additionally rejects merge keys and aliases; it is
        # strictly safer than safe_load. nosec: B506 cannot see the subclass base.
        raw_entries = yaml.load(oidc_federation_raw, Loader=_SafeConfigLoader)  # nosec B506
    except Exception as e:
        logger.error(e)
        raise aiohttp.web.HTTPInternalServerError(
            reason='Failed to parse oidc-federation cfg',
        )

    if not isinstance(raw_entries, list):
        logger.error(f'oidc-federation config is not a list (got {type(raw_entries).__name__})')
        raise aiohttp.web.HTTPInternalServerError(
            reason='Failed to parse oidc-federation cfg',
        )

    # Parse each entry in isolation: a single malformed entry grants nothing and
    # is skipped-and-logged, rather than failing the whole org's config.
    oidc_federation_config = []
    for index, oidc_federation_entry in enumerate(raw_entries):
        try:
            oidc_federation_config.append(
                dacite.from_dict(
                    data_class=models.OidcFederationEntry,
                    data=oidc_federation_entry,
                    config=dacite.Config(cast=[enum.Enum]),
                )
            )
        except Exception as e:
            logger.warning(f'skipping invalid oidc-federation entry at index {index}: {e}')
    return oidc_federation_config
