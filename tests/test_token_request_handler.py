import pytest
import aiohttp.web

import github_oidc_federation.models as models
import github_oidc_federation.token_request_handler as token_request_handler


ISSUER = 'https://token.actions.githubusercontent.com'
ALLOWED_HOSTS = {'github.com'}


def _entry(permissions, repositories=None, subject='repo:org/repo:ref:refs/heads/main'):
    return models.OidcFederationEntry(
        issuer=ISSUER,
        subject=subject,
        permissions={k: models.PermissionLevel(v) for k, v in permissions.items()},
        repositories=repositories,
        principals=None,
    )


# --- _validate_request ---


def test_validate_request_missing_token_raises():
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='Missing token'):
        token_request_handler._validate_request(
            None, 'github.com', 'org', {'contents': 'read'}, None, ALLOWED_HOSTS
        )


def test_validate_request_missing_host_raises():
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='Missing host'):
        token_request_handler._validate_request(
            'tok', None, 'org', {'contents': 'read'}, None, ALLOWED_HOSTS
        )


def test_validate_request_disallowed_host_raises():
    with pytest.raises(aiohttp.web.HTTPForbidden, match='not supported'):
        token_request_handler._validate_request(
            'tok', 'evil.example.com', 'org', {'contents': 'read'}, None, ALLOWED_HOSTS
        )


def test_validate_request_missing_organization_raises():
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='Missing organization'):
        token_request_handler._validate_request(
            'tok', 'github.com', None, {'contents': 'read'}, None, ALLOWED_HOSTS
        )


def test_validate_request_missing_permissions_raises():
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='Permissions'):
        token_request_handler._validate_request(
            'tok', 'github.com', 'org', None, None, ALLOWED_HOSTS
        )


def test_validate_request_permissions_not_dict_raises():
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='Permissions'):
        token_request_handler._validate_request(
            'tok', 'github.com', 'org', ['contents'], None, ALLOWED_HOSTS
        )


def test_validate_request_repositories_not_list_raises():
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='array'):
        token_request_handler._validate_request(
            'tok', 'github.com', 'org', {'contents': 'read'}, 'my-repo', ALLOWED_HOSTS
        )


def test_validate_request_repository_with_invalid_chars_raises():
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='not supported'):
        token_request_handler._validate_request(
            'tok', 'github.com', 'org', {'contents': 'read'}, ['../evil'], ALLOWED_HOSTS
        )


def test_validate_request_valid_passes():
    token_request_handler._validate_request(
        'tok', 'github.com', 'org', {'contents': 'read'}, ['my-repo'], ALLOWED_HOSTS
    )


@pytest.mark.parametrize(
    'bad_org',
    [
        'evil.com/x/y?z://',  # scheme smuggling
        'my-org/../other',  # path smuggling
        'org/repo',  # bare slash
        'a://b',  # scheme only
        '-org',  # leading hyphen
        'org_name',  # underscore not allowed
        '.',  # dot
    ],
)
def test_validate_request_rejects_non_charset_organization(bad_org):
    with pytest.raises(aiohttp.web.HTTPBadRequest, match='organization'):
        token_request_handler._validate_request(
            'tok', 'github.com', bad_org, {'contents': 'read'}, None, ALLOWED_HOSTS
        )


@pytest.mark.parametrize('good_org', ['gardener', 'my-org-1', 'My-Org', 'a'])
def test_validate_request_accepts_valid_organization(good_org):
    # Should not raise.
    token_request_handler._validate_request(
        'tok', 'github.com', good_org, {'contents': 'read'}, None, ALLOWED_HOSTS
    )


# --- _check_matching_repositories ---


def test_check_matching_repositories_falsy_entry_repos_now_denies(make_token_request):
    req = make_token_request(requested_repositories=['repo-a'])
    assert (
        token_request_handler._check_matching_repositories(req, _entry({'contents': 'read'}))
        is False
    )


def test_check_matching_repositories_repositories_all_allows_unscoped(make_token_request):
    req = make_token_request(requested_repositories=['repo-a'])
    entry = models.OidcFederationEntry(
        issuer=ISSUER,
        subject='repo:org/repo:ref:refs/heads/main',
        permissions={'contents': models.PermissionLevel.READ},
        repositories='all',
        principals=None,
    )
    assert token_request_handler._check_matching_repositories(req, entry) is True


def test_check_matching_repositories_entry_repos_require_request_repos(make_token_request):
    req = make_token_request(requested_repositories=None)
    assert (
        token_request_handler._check_matching_repositories(
            req, _entry({'contents': 'read'}, ['repo-a'])
        )
        is False
    )


def test_check_matching_repositories_all_requested_in_entry_passes(make_token_request):
    req = make_token_request(requested_repositories=['repo-a'])
    assert (
        token_request_handler._check_matching_repositories(
            req, _entry({'contents': 'read'}, ['repo-a', 'repo-b'])
        )
        is True
    )


def test_check_matching_repositories_requested_not_in_entry_fails(make_token_request):
    req = make_token_request(requested_repositories=['repo-c'])
    assert (
        token_request_handler._check_matching_repositories(
            req, _entry({'contents': 'read'}, ['repo-a'])
        )
        is False
    )


# --- _check_claims_bound_to_org ---


def test_claims_bound_to_org_owner_matches_org_passes(make_token_request):
    req = make_token_request(organization='gardener')
    claims = {'repository_owner': 'gardener', 'repository': 'gardener/x'}
    assert (
        token_request_handler._check_claims_bound_to_org(
            req, _entry({'contents': 'read'}), claims, strict=True
        )
        is True
    )


def test_claims_bound_to_org_mismatch_strict_denies(make_token_request):
    req = make_token_request(organization='gardener')
    claims = {'repository_owner': 'evil', 'repository': 'evil/x'}
    assert (
        token_request_handler._check_claims_bound_to_org(
            req, _entry({'contents': 'read'}), claims, strict=True
        )
        is False
    )


def test_claims_bound_to_org_mismatch_nonstrict_warns_and_passes(make_token_request):
    req = make_token_request(organization='gardener')
    claims = {'repository_owner': 'evil'}
    assert (
        token_request_handler._check_claims_bound_to_org(
            req, _entry({'contents': 'read'}), claims, strict=False
        )
        is True
    )


def test_claims_bound_to_org_opt_in_allows_cross_org(make_token_request):
    req = make_token_request(organization='gardener')
    entry = models.OidcFederationEntry(
        issuer=ISSUER,
        subject='repo:k/r:ref:refs/heads/main',
        permissions={'contents': models.PermissionLevel.READ},
        repositories=None,
        principals=None,
        allow_cross_org=True,
    )
    claims = {'repository_owner': 'kubernetes'}
    assert token_request_handler._check_claims_bound_to_org(req, entry, claims, strict=True) is True


def test_claims_bound_to_org_fallback_to_repository_owner_segment(make_token_request):
    req = make_token_request(organization='gardener')
    claims = {'repository': 'gardener/x'}  # no repository_owner
    assert (
        token_request_handler._check_claims_bound_to_org(
            req, _entry({'contents': 'read'}), claims, strict=True
        )
        is True
    )


def test_claims_bound_to_org_no_owner_strict_denies(make_token_request):
    req = make_token_request(organization='gardener')
    assert (
        token_request_handler._check_claims_bound_to_org(
            req, _entry({'contents': 'read'}), {'sub': 'x'}, strict=True
        )
        is False
    )


def test_claims_bound_to_org_no_owner_nonstrict_passes(make_token_request):
    req = make_token_request(organization='gardener')
    assert (
        token_request_handler._check_claims_bound_to_org(
            req, _entry({'contents': 'read'}), {'sub': 'x'}, strict=False
        )
        is True
    )


def test_claims_bound_to_org_owner_match_is_case_insensitive(make_token_request):
    # GitHub owner names are case-insensitive; a case variant must still match
    # (strict mode must not falsely deny, warn mode must not emit spurious noise).
    req = make_token_request(organization='gardener')
    claims = {'repository_owner': 'Gardener'}
    assert (
        token_request_handler._check_claims_bound_to_org(
            req, _entry({'contents': 'read'}), claims, strict=True
        )
        is True
    )


# --- _check_permissions ---


def test_check_permissions_requested_within_allowed_passes(make_token_request):
    req = make_token_request(permissions={'contents': 'read'})
    assert token_request_handler._check_permissions(req, _entry({'contents': 'write'})) is True


def test_check_permissions_requested_equal_to_allowed_passes(make_token_request):
    req = make_token_request(permissions={'contents': 'write'})
    assert token_request_handler._check_permissions(req, _entry({'contents': 'write'})) is True


def test_check_permissions_requested_exceeds_allowed_fails(make_token_request):
    req = make_token_request(permissions={'contents': 'admin'})
    assert token_request_handler._check_permissions(req, _entry({'contents': 'write'})) is False


def test_check_permissions_permission_not_in_entry_fails(make_token_request):
    req = make_token_request(permissions={'actions': 'read'})
    assert token_request_handler._check_permissions(req, _entry({'contents': 'read'})) is False


def test_check_permissions_multiple_all_valid_passes(make_token_request):
    req = make_token_request(permissions={'contents': 'read', 'actions': 'read'})
    assert (
        token_request_handler._check_permissions(
            req, _entry({'contents': 'write', 'actions': 'admin'})
        )
        is True
    )


def test_check_permissions_multiple_one_invalid_fails(make_token_request):
    req = make_token_request(permissions={'contents': 'write', 'actions': 'admin'})
    assert (
        token_request_handler._check_permissions(
            req, _entry({'contents': 'write', 'actions': 'read'})
        )
        is False
    )


# --- _check_org_permissions_without_repository_scope ---


def test_org_permissions_without_repo_scope_no_repos_passes(make_token_request):
    req = make_token_request(
        permissions={'organization_secrets': 'read'},
        requested_repositories=None,
    )
    assert token_request_handler._check_org_permissions_without_repository_scope(req) is True


def test_org_permissions_without_repo_scope_with_org_permission_fails(make_token_request):
    req = make_token_request(
        permissions={'organization_secrets': 'read'},
        requested_repositories=['repo-a'],
    )
    assert token_request_handler._check_org_permissions_without_repository_scope(req) is False


def test_org_permissions_without_repo_scope_without_org_permission_passes(make_token_request):
    req = make_token_request(permissions={'contents': 'read'}, requested_repositories=['repo-a'])
    assert token_request_handler._check_org_permissions_without_repository_scope(req) is True


# --- _is_request_authorized ---


def test_run_context_write_entry_without_context_strict_denies():
    entry = models.OidcFederationEntry(
        issuer=ISSUER,
        subject=None,
        permissions={'contents': models.PermissionLevel.WRITE},
        repositories=['r'],
        principals=[{'repository': 'org/r'}],
    )
    assert (
        token_request_handler._check_run_context_for_write(
            entry, {'repository': 'org/r'}, strict=True
        )
        is False
    )


def test_run_context_write_entry_without_context_nonstrict_passes():
    entry = models.OidcFederationEntry(
        issuer=ISSUER,
        subject=None,
        permissions={'contents': models.PermissionLevel.WRITE},
        repositories=['r'],
        principals=[{'repository': 'org/r'}],
    )
    assert (
        token_request_handler._check_run_context_for_write(
            entry, {'repository': 'org/r'}, strict=False
        )
        is True
    )


def test_run_context_write_entry_with_ref_pin_passes_strict():
    entry = models.OidcFederationEntry(
        issuer=ISSUER,
        subject=None,
        permissions={'contents': models.PermissionLevel.WRITE},
        repositories=['r'],
        principals=[{'repository': 'org/r', 'ref': 'refs/heads/main'}],
    )
    assert (
        token_request_handler._check_run_context_for_write(
            entry, {'repository': 'org/r', 'ref': 'refs/heads/main'}, strict=True
        )
        is True
    )


def test_run_context_read_only_entry_passes_strict():
    entry = models.OidcFederationEntry(
        issuer=ISSUER,
        subject=None,
        permissions={'contents': models.PermissionLevel.READ},
        repositories=['r'],
        principals=[{'repository': 'org/r'}],
    )
    assert (
        token_request_handler._check_run_context_for_write(
            entry, {'repository': 'org/r'}, strict=True
        )
        is True
    )


def test_run_context_subject_only_write_strict_denies():
    entry = models.OidcFederationEntry(
        issuer=ISSUER,
        subject='repo:o/r:ref:refs/heads/main',
        permissions={'contents': models.PermissionLevel.WRITE},
        repositories=['r'],
        principals=None,
    )
    assert token_request_handler._check_run_context_for_write(entry, {}, strict=True) is False


def _authz(
    req, entry, principal=None, claims=None, strict_claims_org=False, strict_run_context=False
):
    return token_request_handler._is_request_authorized(
        req,
        entry,
        principal if principal is not None else {'repository': 'my-org/r'},
        claims if claims is not None else {'repository_owner': 'my-org'},
        strict_claims_org,
        strict_run_context,
    )


def test_is_request_authorized_fully_authorized(make_token_request):
    req = make_token_request(permissions={'contents': 'read'}, requested_repositories=['repo-a'])
    assert _authz(req, _entry({'contents': 'write'}, repositories=['repo-a'])) is True


def test_is_request_authorized_repository_mismatch(make_token_request):
    req = make_token_request(permissions={'contents': 'read'}, requested_repositories=['repo-b'])
    assert _authz(req, _entry({'contents': 'write'}, repositories=['repo-a'])) is False


def test_is_request_authorized_permission_level_exceeded(make_token_request):
    req = make_token_request(permissions={'contents': 'admin'})
    assert _authz(req, _entry({'contents': 'read'}, repositories=['repo-a'])) is False


def test_is_request_authorized_org_permission_with_repo(make_token_request):
    req = make_token_request(
        permissions={'organization_secrets': 'read'},
        requested_repositories=['repo-a'],
    )
    assert _authz(req, _entry({'organization_secrets': 'admin'}, repositories=['repo-a'])) is False


def test_is_request_authorized_strict_run_context_denies_write_without_ref(make_token_request):
    req = make_token_request(permissions={'contents': 'read'}, requested_repositories=['repo-a'])
    entry = _entry({'contents': 'write'}, repositories=['repo-a'])
    assert _authz(req, entry, strict_run_context=True) is False
    assert _authz(req, entry, strict_run_context=False) is True


def test_is_request_authorized_strict_claims_org_denies_mismatch(make_token_request):
    req = make_token_request(
        organization='gardener', permissions={'contents': 'read'}, requested_repositories=['repo-a']
    )
    entry = _entry({'contents': 'write'}, repositories=['repo-a'])
    assert _authz(req, entry, claims={'repository_owner': 'evil'}, strict_claims_org=True) is False
