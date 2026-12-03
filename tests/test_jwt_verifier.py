import json
import time
import unittest.mock

import aiohttp.web
import cryptography.hazmat.primitives.asymmetric.rsa as crypto_rsa
import cryptography.hazmat.primitives.serialization as crypto_serialization
import jwt
import jwt.algorithms
import pytest

import github_oidc_federation.jwt_verifier as jwt_verifier


ISSUER = 'https://token.actions.githubusercontent.com'
AUDIENCE = 'github-oidc-federation'
SUBJECT = 'repo:org/repo:ref:refs/heads/main'
ALLOWED_ISSUERS = (ISSUER,)


@pytest.fixture(autouse=True)
def clear_public_key_cache():
    jwt_verifier._fetch_public_key.cache_clear()
    yield
    jwt_verifier._fetch_public_key.cache_clear()


@pytest.fixture(scope='module')
def rsa_key_pair():
    private_key = crypto_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=crypto_serialization.Encoding.PEM,
        format=crypto_serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=crypto_serialization.NoEncryption(),
    )
    return private_key, public_key, private_pem


@pytest.fixture(scope='module')
def kid():
    return 'test-key-id'


def _make_token(private_pem: bytes, kid: str, claims_override=None):
    claims = {
        'iss': ISSUER,
        'sub': SUBJECT,
        'aud': AUDIENCE,
        **(claims_override or {}),
    }
    return jwt.encode(claims, private_pem, algorithm='RS256', headers={'kid': kid})


def _make_jwks(public_key, kid: str) -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public_key))
    jwk['kid'] = kid
    return {'keys': [jwk]}


_SENTINEL = object()


def _mock_response(json_data: dict):
    res = unittest.mock.MagicMock()
    res.ok = True
    res.to_json.return_value = json_data
    return res


def _mock_fetch(jwks_payload: dict, openid_cfg=_SENTINEL):
    default_cfg = {'jwks_uri': f'{ISSUER}/jwks'}

    async def _side_effect(url, **_):
        if 'openid-configuration' in url:
            return _mock_response(default_cfg if openid_cfg is _SENTINEL else openid_cfg)
        return _mock_response(jwks_payload)

    return _side_effect


# --- extract_issuer ---


def test_extract_issuer_from_unverified_token(rsa_key_pair, kid):
    _, _, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    assert jwt_verifier.extract_issuer(token) == ISSUER


def test_extract_issuer_missing_raises_bad_request():
    token = jwt.encode({'sub': SUBJECT}, 'secret-key-long-enough-for-hmac-256', algorithm='HS256')
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='Missing issuer'):
        jwt_verifier.extract_issuer(token)


# --- verify_jwt ---


async def test_verify_jwt_valid_token_returns_claims(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, kid)

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks),
    ):
        claims = await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)

    assert claims['sub'] == SUBJECT
    assert claims['iss'] == ISSUER


async def test_verify_jwt_wrong_issuer_raises_unauthorized(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, kid)

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks, openid_cfg={'jwks_uri': 'https://evil.example.com/jwks'}),
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized, match='Token verification failed'):
            await jwt_verifier.verify_jwt(
                token, 'https://evil.example.com', AUDIENCE, ('https://evil.example.com',)
            )


async def test_verify_jwt_unknown_kid_raises_unauthorized(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, 'other-kid')

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks),
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


async def test_verify_jwt_missing_sub_claim_raises_bad_request(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    jwks = _make_jwks(public_key, kid)
    token_no_sub = jwt.encode(
        {'iss': ISSUER, 'aud': AUDIENCE},
        private_pem,
        algorithm='RS256',
        headers={'kid': kid},
    )

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks),
    ):
        with pytest.raises(aiohttp.web.HTTPBadRequest, match='Missing sub claim'):
            await jwt_verifier.verify_jwt(token_no_sub, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


async def test_verify_jwt_missing_jwks_uri_raises_bad_request(rsa_key_pair, kid):
    _, _, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch({}, openid_cfg={}),
    ):
        with pytest.raises(aiohttp.web.HTTPBadRequest, match='Missing jwks_uri'):
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


async def test_verify_jwt_fetch_failure_raises_500(rsa_key_pair, kid):
    _, _, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=ConnectionError('network error'),
    ):
        with pytest.raises(aiohttp.web.HTTPInternalServerError):
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


async def test_verify_jwt_future_iat_within_leeway_passes(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    jwks = _make_jwks(public_key, kid)
    token = _make_token(private_pem, kid, claims_override={'iat': int(time.time()) + 5})

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks),
    ):
        claims = await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)

    assert claims['sub'] == SUBJECT


async def test_verify_jwt_future_iat_beyond_leeway_raises_unauthorized(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    jwks = _make_jwks(public_key, kid)
    token = _make_token(private_pem, kid, claims_override={'iat': int(time.time()) + 60})

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks),
    ):
        with pytest.raises(aiohttp.web.HTTPUnauthorized):
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


def test_validate_issuer_accepts_allowlisted_https():
    # does not raise
    jwt_verifier.validate_issuer('https://good.example', ('https://good.example',))


def test_validate_issuer_rejects_issuer_not_in_allowlist():
    with pytest.raises(aiohttp.web.HTTPForbidden):
        jwt_verifier.validate_issuer('https://evil.example', ('https://good.example',))


def test_validate_issuer_rejects_empty_allowlist():
    with pytest.raises(aiohttp.web.HTTPForbidden):
        jwt_verifier.validate_issuer('https://good.example', ())


def test_validate_issuer_rejects_http_scheme():
    with pytest.raises(aiohttp.web.HTTPForbidden):
        jwt_verifier.validate_issuer('http://good.example', ('http://good.example',))


def test_validate_issuer_rejects_query():
    with pytest.raises(aiohttp.web.HTTPForbidden):
        jwt_verifier.validate_issuer('https://good.example/?x=1', ('https://good.example/?x=1',))


def test_validate_issuer_rejects_fragment():
    with pytest.raises(aiohttp.web.HTTPForbidden):
        jwt_verifier.validate_issuer('https://good.example/#x', ('https://good.example/#x',))


async def test_verify_jwt_rejects_issuer_not_in_allowlist_without_fetch(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, kid)

    fetch = unittest.mock.AsyncMock(side_effect=_mock_fetch(jwks))
    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        fetch,
    ):
        with pytest.raises(aiohttp.web.HTTPForbidden):
            # ISSUER is valid, but the allowlist does not contain it
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ('https://other.example',))
    # no network touched when the issuer is rejected
    fetch.assert_not_awaited()


async def test_verify_jwt_rejects_jwks_uri_cross_origin(rsa_key_pair, kid):
    # issuer is allowlisted, but openid-config points jwks_uri at a DIFFERENT
    # origin — the second-GET SSRF leg. Must be rejected.
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, kid)

    cross_origin_cfg = {'jwks_uri': 'https://evil.example/jwks'}
    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks, openid_cfg=cross_origin_cfg),
    ):
        with pytest.raises(aiohttp.web.HTTPBadRequest):
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


async def test_verify_jwt_allows_jwks_uri_same_origin(rsa_key_pair, kid):
    # jwks_uri on the same origin as the issuer verifies normally
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, kid)

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks, openid_cfg={'jwks_uri': f'{ISSUER}/keys'}),
    ):
        claims = await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)

    assert claims['sub'] == SUBJECT


async def test_verify_jwt_rejects_jwks_uri_with_query(rsa_key_pair, kid):
    # same origin, but jwks_uri carries a query — reject (hardening per spec)
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, kid)

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks, openid_cfg={'jwks_uri': f'{ISSUER}/keys?x=1'}),
    ):
        with pytest.raises(aiohttp.web.HTTPBadRequest):
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


async def test_verify_jwt_rejects_jwks_uri_with_fragment(rsa_key_pair, kid):
    _, public_key, private_pem = rsa_key_pair
    token = _make_token(private_pem, kid)
    jwks = _make_jwks(public_key, kid)

    with unittest.mock.patch(
        'github_oidc_federation.jwt_verifier.http_client.fetch_with_retries',
        side_effect=_mock_fetch(jwks, openid_cfg={'jwks_uri': f'{ISSUER}/keys#frag'}),
    ):
        with pytest.raises(aiohttp.web.HTTPBadRequest):
            await jwt_verifier.verify_jwt(token, ISSUER, AUDIENCE, ALLOWED_ISSUERS)


def test_same_origin_treats_implicit_and_explicit_default_port_equal():
    # https://h and https://h:443 are the same origin — must not false-mismatch
    assert jwt_verifier._same_origin('https://ghe.example/keys', 'https://ghe.example:443')
    assert jwt_verifier._same_origin('https://ghe.example:443/keys', 'https://ghe.example')
