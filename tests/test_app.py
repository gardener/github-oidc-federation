import unittest.mock

import github_oidc_federation.app as app_module
import github_oidc_federation.models as models


def _parse(argv):
    with unittest.mock.patch('sys.argv', ['app.py', *argv]):
        return app_module.parse_args()


# --- parse_args: strict flags ---


def test_parse_args_strict_flags_default_false():
    args = _parse([])
    assert args.strict_claims_org is False
    assert args.strict_run_context is False


def test_parse_args_strict_claims_org_flag_sets_true():
    args = _parse(['--strict-claims-org'])
    assert args.strict_claims_org is True
    assert args.strict_run_context is False


def test_parse_args_strict_run_context_flag_sets_true():
    args = _parse(['--strict-run-context'])
    assert args.strict_run_context is True


# --- build_app: strict flags land in app ---


def _cred():
    cred = unittest.mock.MagicMock(spec=models.GitHubAppCredentials)
    cred.host = 'github.com'
    return cred


def test_build_app_strict_flags_default_false():
    app = app_module.build_app(
        github_app_credentials=[_cred()], expected_audience='aud'
    )
    assert app['strict_claims_org'] is False
    assert app['strict_run_context'] is False


def test_build_app_strict_flags_propagate():
    app = app_module.build_app(
        github_app_credentials=[_cred()],
        expected_audience='aud',
        strict_claims_org=True,
        strict_run_context=True,
    )
    assert app['strict_claims_org'] is True
    assert app['strict_run_context'] is True
