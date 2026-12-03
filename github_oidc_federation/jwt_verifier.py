import collections.abc
import datetime
import logging
import urllib.parse

import aiohttp.web
import jwt
import jwt.algorithms
import async_lru

import github_oidc_federation.http_client as http_client


logger = logging.getLogger(__name__)


def extract_issuer(raw_jwt: str) -> str:
    decoded_jwt = jwt.decode(jwt=raw_jwt, options={'verify_signature': False})
    issuer = decoded_jwt.get('iss')
    if not issuer:
        raise aiohttp.web.HTTPBadRequest(reason='Missing issuer in token')
    return issuer


def validate_issuer(issuer: str, allowed_issuers: collections.abc.Container[str]) -> None:
    # Only operator-allowlisted issuers may be dereferenced; org config may
    # narrow this set but never introduce an issuer. Fail closed: an unset /
    # empty allowlist rejects every issuer.
    if issuer not in allowed_issuers:
        raise aiohttp.web.HTTPForbidden(reason=f'The issuer {issuer} is not supported')

    split = urllib.parse.urlsplit(issuer)
    if split.scheme != 'https' or not split.netloc or split.query or split.fragment:
        raise aiohttp.web.HTTPForbidden(reason=f'The issuer {issuer} is not a valid https URL')


_DEFAULT_PORTS = {'https': 443, 'http': 80}


def _effective_port(split: urllib.parse.SplitResult) -> int | None:
    return split.port if split.port is not None else _DEFAULT_PORTS.get(split.scheme)


def _same_origin(a: str, b: str) -> bool:
    sa, sb = urllib.parse.urlsplit(a), urllib.parse.urlsplit(b)
    return (sa.scheme, sa.hostname, _effective_port(sa)) == (
        sb.scheme,
        sb.hostname,
        _effective_port(sb),
    )


async def verify_jwt(
    raw_jwt: str,
    issuer: str,
    audience: str,
    allowed_issuers: collections.abc.Container[str],
) -> dict:
    validate_issuer(issuer, allowed_issuers)
    unverified_header = jwt.get_unverified_header(raw_jwt)
    kid = unverified_header.get('kid')
    public_key = await _fetch_public_key(issuer, kid)

    try:
        claims = jwt.decode(
            jwt=raw_jwt,
            key=public_key,
            algorithms=['RS256'],
            audience=audience,
            issuer=issuer,
            leeway=datetime.timedelta(seconds=10),
        )
    except Exception as e:
        logger.error(e)
        raise aiohttp.web.HTTPUnauthorized(reason='Token verification failed')

    if not claims.get('sub'):
        raise aiohttp.web.HTTPBadRequest(reason='Missing sub claim in token')

    return claims


@async_lru.alru_cache(maxsize=2048, ttl=60 * 60 * 24)  # 24 hours
async def _fetch_public_key(issuer: str, kid: str):
    try:
        openid_configuration_response = await http_client.fetch_with_retries(
            url=f'{issuer}/.well-known/openid-configuration',
            method='GET',
        )
    except Exception:
        raise aiohttp.web.HTTPInternalServerError(
            reason='Failed to fetch issuer openid-configuration',
        )

    if not (jwks_uri := openid_configuration_response.to_json().get('jwks_uri')):
        raise aiohttp.web.HTTPBadRequest(
            reason='Missing jwks_uri in issuer openid-configuration',
        )

    # The jwks_uri comes verbatim from the issuer's response; bind it to the
    # issuer's origin and reject any query/fragment so a hostile
    # openid-configuration cannot redirect the second GET at an arbitrary target.
    jwks_split = urllib.parse.urlsplit(jwks_uri)
    if jwks_split.query or jwks_split.fragment or not _same_origin(jwks_uri, issuer):
        raise aiohttp.web.HTTPBadRequest(
            reason='jwks_uri is not a valid same-origin URL',
        )

    try:
        jwks_res = await http_client.fetch_with_retries(url=jwks_uri, method='GET')
    except Exception:
        raise aiohttp.web.HTTPInternalServerError(
            reason='Failed to fetch issuer JWKS',
        )

    for jwk in jwks_res.to_json().get('keys', []):
        if jwk.get('kid') == kid:
            return jwt.algorithms.RSAAlgorithm.from_jwk(jwk)

    raise aiohttp.web.HTTPUnauthorized(reason='Token verification failed')
