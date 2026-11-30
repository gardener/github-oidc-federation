import unittest.mock

import pytest

import github_oidc_federation.models as models


@pytest.fixture
def make_entry():
    def _make(
        issuer='https://token.actions.githubusercontent.com',
        subject='repo:org/repo:ref:refs/heads/main',
        permissions=None,
        repositories=None,
        principals=None,
    ):
        return models.OidcFederationEntry(
            issuer=issuer,
            subject=subject,
            permissions=permissions or {'contents': models.PermissionLevel.READ},
            repositories=repositories,
            principals=principals,
        )

    return _make


@pytest.fixture
def make_token_request():
    def _make(
        raw_jwt='tok',
        host='github.com',
        organization='my-org',
        permissions=None,
        requested_repositories=None,
        issuer='https://token.actions.githubusercontent.com',
        repo_url='github.com/my-org/.github-oidc',
        repo_name='.github-oidc',
        credential=None,
    ):
        return models.TokenRequest(
            raw_jwt=raw_jwt,
            host=host,
            organization=organization,
            permissions=permissions or {'contents': 'read'},
            requested_repositories=requested_repositories,
            issuer=issuer,
            repo_url=repo_url,
            repo_name=repo_name,
            credential=credential or unittest.mock.MagicMock(),
        )

    return _make
