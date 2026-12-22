"""Tests that run the REAL scanner code against a fake AWS made by moto.

How this works
--------------
`mock_aws()` (from the moto library) intercepts every boto3 call made inside
its `with` block. Instead of going to the internet, the call is answered by an
in-memory copy of S3, S3 Control and STS. So:

  * the test creates buckets, public ACLs, policies and Block Public Access
    settings with ordinary boto3 calls (just as you would on real AWS),
  * the scanner then lists and inspects them with its normal boto3 calls,
  * when the block ends, everything is thrown away.

Nothing here can reach your real AWS account. The autouse fixture below also
points boto3 at fake credentials and at config files that do not exist, so even
a mistake could not pick up your real profile.

Run:
    pip install "moto[s3]" boto3 pytest
    pytest -q test_with_moto.py
(If moto says another package is missing, use: pip install "moto[all]")
"""
import json

import pytest

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")
if not hasattr(moto, "mock_aws"):
    pytest.skip("needs moto 5 or newer: pip install -U moto", allow_module_level=True)

from moto import mock_aws  # noqa: E402

import s3_exposure_scan as scanner  # noqa: E402

REGION = "us-east-1"
ACCOUNT = "123456789012"  # the fake account id moto uses by default


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch, tmp_path):
    """Make sure no real credentials or profiles can be used by these tests."""
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))


def all_flags(**flags):
    cfg = {k: False for k in scanner.BPA_KEYS}
    cfg.update(flags)
    return cfg


class Aws:
    """Small helper for building a fake account."""

    def __init__(self):
        self.s3 = boto3.client("s3", region_name=REGION)
        self.s3control = boto3.client("s3control", region_name=REGION)

    def bucket(self, name, acl=None, public_policy=False, grants=None):
        self.s3.create_bucket(Bucket=name)
        if acl:
            self.s3.put_bucket_acl(Bucket=name, ACL=acl)
        if grants:  # explicit grants, e.g. {"GrantRead": 'uri="..."'}
            self.s3.put_bucket_acl(Bucket=name, **grants)
        if public_policy:
            self.s3.put_bucket_policy(Bucket=name, Policy=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{name}/*",
                }],
            }))

    def bucket_bpa(self, name, **flags):
        self.s3.put_public_access_block(
            Bucket=name, PublicAccessBlockConfiguration=all_flags(**flags))

    def account_bpa(self, **flags):
        self.s3control.put_public_access_block(
            AccountId=ACCOUNT, PublicAccessBlockConfiguration=all_flags(**flags))

    def require_policy_evaluation(self):
        """Skip the test if this moto version does not judge public policies."""
        self.bucket("zz-policy-probe", public_policy=True)
        try:
            status = self.s3.get_bucket_policy_status(Bucket="zz-policy-probe")
            is_public = status["PolicyStatus"]["IsPublic"]
        except Exception as exc:  # NotImplemented in older moto versions
            pytest.skip(f"moto cannot evaluate bucket policies here: {exc}")
        finally:
            self.s3.delete_bucket_policy(Bucket="zz-policy-probe")
            self.s3.delete_bucket(Bucket="zz-policy-probe")
        if not is_public:
            pytest.skip("this moto version reports public policies as not public")

    def scan(self, workers=1, label="moto"):
        """Scan through the same client-building code the command line uses."""
        return scanner.scan_account(
            label, lambda: scanner.make_boto_clients(None, REGION, workers), workers)


@pytest.fixture
def aws():
    with mock_aws():
        yield Aws()


def verdicts(entry):
    return {r["bucket"]: r["verdict"] for r in entry["buckets"]}


# ---------------------------------------------------------------- basics
def test_empty_account_finds_no_buckets(aws):
    entry = aws.scan()
    assert entry["error"] == "" and entry["buckets"] == []
    assert entry["account_id"] == ACCOUNT


def test_default_bucket_is_private(aws):
    aws.bucket("plain-bucket")
    assert verdicts(aws.scan()) == {"plain-bucket": scanner.PRIVATE}


# ------------------------------------------------------------------ ACLs
def test_public_read_acl_is_public(aws):
    aws.bucket("open-read", acl="public-read")
    entry = aws.scan()
    result = entry["buckets"][0]
    assert result["verdict"] == scanner.PUBLIC
    assert {"group": "AllUsers", "permission": "READ"} in result["acl_grants"]


def test_public_read_write_canned_acl_is_public(aws):
    # Real AWS returns READ and WRITE for this canned ACL; moto may return fewer
    # grants, so only the verdict and the group are checked here.
    aws.bucket("open-rw", acl="public-read-write")
    result = aws.scan()["buckets"][0]
    assert result["verdict"] == scanner.PUBLIC
    assert any(g["group"] == "AllUsers" for g in result["acl_grants"])


def test_explicit_read_and_write_grants_are_both_reported(aws):
    uri = f'uri="{scanner.ALL_USERS}"'
    aws.bucket("open-rw", grants={"GrantRead": uri, "GrantWrite": uri})
    result = aws.scan()["buckets"][0]
    permissions = {g["permission"] for g in result["acl_grants"] if g["group"] == "AllUsers"}
    assert result["verdict"] == scanner.PUBLIC
    assert permissions == {"READ", "WRITE"}


def test_authenticated_read_acl_is_public(aws):
    aws.bucket("any-aws-user", acl="authenticated-read")
    result = aws.scan()["buckets"][0]
    assert result["verdict"] == scanner.PUBLIC
    assert {"group": "AuthenticatedUsers", "permission": "READ"} in result["acl_grants"]


def test_private_acl_is_private(aws):
    aws.bucket("closed", acl="private")
    assert verdicts(aws.scan()) == {"closed": scanner.PRIVATE}


# ------------------------------------------------- Block Public Access layer
def test_bucket_level_ignore_public_acls_makes_it_blocked(aws):
    aws.bucket("legacy", acl="public-read")
    aws.bucket_bpa("legacy", IgnorePublicAcls=True)
    assert verdicts(aws.scan()) == {"legacy": scanner.BLOCKED}


def test_account_level_ignore_public_acls_makes_it_blocked(aws):
    aws.bucket("legacy", acl="public-read")
    aws.account_bpa(IgnorePublicAcls=True)
    entry = aws.scan()
    assert verdicts(entry) == {"legacy": scanner.BLOCKED}
    assert entry["account_bpa"]["IgnorePublicAcls"] is True


def test_block_public_acls_alone_does_not_hide_an_existing_public_acl(aws):
    aws.bucket("legacy", acl="public-read")
    aws.bucket_bpa("legacy", BlockPublicAcls=True)  # only stops NEW public ACLs
    assert verdicts(aws.scan()) == {"legacy": scanner.PUBLIC}


def test_account_without_block_public_access_is_read_as_all_off(aws):
    aws.bucket("plain")
    entry = aws.scan()
    assert entry["account_bpa"] == {k: False for k in scanner.BPA_KEYS}
    assert entry["account_bpa_error"] == ""


# ----------------------------------------------------------- policy layer
def test_public_policy_is_public(aws):
    aws.require_policy_evaluation()
    aws.bucket("policy-open", public_policy=True)
    result = aws.scan()["buckets"][0]
    assert result["verdict"] == scanner.PUBLIC
    assert result["policy"] == scanner.STATE_PUBLIC and result["acl"] == scanner.STATE_PRIVATE


def test_public_policy_with_restrict_public_buckets_is_blocked(aws):
    aws.require_policy_evaluation()
    aws.bucket("policy-open", public_policy=True)
    aws.bucket_bpa("policy-open", RestrictPublicBuckets=True)
    assert verdicts(aws.scan()) == {"policy-open": scanner.BLOCKED}


# --------------------------------------------------------- whole account
def build_mixed_account(aws):
    aws.bucket("a-private")
    aws.bucket("b-open", acl="public-read")
    aws.bucket("c-blocked", acl="public-read")
    aws.bucket_bpa("c-blocked", IgnorePublicAcls=True)
    aws.bucket("d-auth", acl="authenticated-read")


def test_mixed_account_gets_the_right_verdict_per_bucket(aws):
    build_mixed_account(aws)
    assert verdicts(aws.scan()) == {
        "a-private": scanner.PRIVATE,
        "b-open": scanner.PUBLIC,
        "c-blocked": scanner.BLOCKED,
        "d-auth": scanner.PUBLIC,
    }


def test_parallel_scan_gives_the_same_answer_as_sequential(aws):
    build_mixed_account(aws)
    for i in range(20):
        aws.bucket(f"extra-{i:02d}", acl="public-read" if i % 3 == 0 else None)

    def by_name(entry):
        return sorted(entry["buckets"], key=lambda r: r["bucket"])

    assert by_name(aws.scan(workers=1)) == by_name(aws.scan(workers=8))


def test_report_sorts_public_first_and_exit_code_is_1(aws, capsys):
    build_mixed_account(aws)
    entry = aws.scan()
    scanner.print_report([entry])
    lines = capsys.readouterr().out.splitlines()
    assert "PUBLIC" in lines[2] and "PUBLIC" in lines[3]  # two PUBLIC rows first
    assert "BLOCKED" in lines[4] and "PRIVATE" in lines[5]
    assert scanner.exit_code([entry]) == 1


# --------------------------------------------- the real command-line path
def test_main_json_output_and_exit_code(aws, capsys):
    aws.bucket("open-bucket", acl="public-read")
    aws.bucket("closed-bucket")
    code = scanner.main(["--region", REGION, "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    account = data["accounts"][0]
    assert account["account_id"] == ACCOUNT and account["error"] == ""
    assert {b["bucket"]: b["verdict"] for b in account["buckets"]} == {
        "open-bucket": "PUBLIC", "closed-bucket": "PRIVATE"}


def test_main_clean_account_exits_0(aws, capsys):
    aws.bucket("closed-bucket")
    assert scanner.main(["--region", REGION]) == 0
    assert "PRIVATE" in capsys.readouterr().out


def test_main_writes_csv(aws, tmp_path, capsys):
    aws.bucket("open-bucket", acl="public-read")
    aws.bucket("closed-bucket")
    path = tmp_path / "report.csv"
    scanner.main(["--region", REGION, "--csv", str(path)])
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines[0].split(",")[:4] == ["account_id", "profile", "bucket", "verdict"]
    assert "open-bucket" in lines[1] and "PUBLIC" in lines[1]
    assert "closed-bucket" in lines[2]


def test_main_only_risky_hides_private(aws, capsys):
    aws.bucket("open-bucket", acl="public-read")
    aws.bucket("closed-bucket")
    scanner.main(["--region", REGION, "--only-risky"])
    out = capsys.readouterr().out
    assert "open-bucket" in out and "closed-bucket" not in out


# ------------------------------------------- several (simulated) accounts
def test_two_simulated_accounts_and_one_broken_account(capsys):
    """Each `with mock_aws()` block is a separate, empty fake account."""
    entries = []
    with mock_aws():
        a = Aws()
        a.bucket("prod-open", acl="public-read")
        entries.append(a.scan(label="prod"))
    with mock_aws():
        a = Aws()
        a.bucket("stage-closed")
        entries.append(a.scan(label="staging"))

    def broken():
        raise RuntimeError("login expired")

    entries.append(scanner.scan_account("dev", broken))

    scanner.print_report(entries)
    out = capsys.readouterr().out
    assert "ACCOUNT" in out.splitlines()[0]
    assert "Total: 2 buckets scanned: 1 PUBLIC" in out
    assert "Account 'dev' FAILED: RuntimeError" in out
    assert scanner.exit_code(entries) == 1


# ------------------------------------------------ risk ranking and fix commands
def test_risk_and_fix_commands_for_a_public_bucket(aws):
    aws.bucket("open-bucket", acl="public-read")
    aws.bucket("closed-bucket")
    entry = aws.scan(label="prod")
    by_name = {r["bucket"]: r for r in entry["buckets"]}
    assert by_name["open-bucket"]["risk"]["level"] == "HIGH"
    assert by_name["closed-bucket"]["risk"]["level"] == "NONE"
    cmds = [f["command"] for f in by_name["open-bucket"]["fixes"]]
    assert any(c.startswith("aws s3api put-public-access-block --bucket open-bucket") for c in cmds)
    assert "aws s3api put-bucket-acl --bucket open-bucket --acl private --profile prod" in cmds
    assert by_name["closed-bucket"]["fixes"] == []


def test_main_json_has_summary_risk_and_fixes(aws, capsys):
    aws.bucket("open-bucket", acl="public-read")
    aws.bucket("closed-bucket")
    scanner.main(["--region", REGION, "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["by_verdict"]["PUBLIC"] == 1
    top = data["accounts"][0]["buckets"][0]
    assert top["bucket"] == "open-bucket" and top["risk"]["score"] >= 70
    assert top["fixes"][0]["command"].startswith("aws s3api put-public-access-block")


def test_main_fix_commands_flag_prints_commands_but_changes_nothing(aws, capsys):
    aws.bucket("open-bucket", acl="public-read")
    scanner.main(["--region", REGION, "--fix-commands"])
    out = capsys.readouterr().out
    assert "SUGGESTED FIX COMMANDS" in out and "put-bucket-acl --bucket open-bucket" in out
    # the scanner only printed the command: the ACL on the fake bucket is still public
    grants = aws.s3.get_bucket_acl(Bucket="open-bucket")["Grants"]
    assert any(g["Grantee"].get("URI", "").endswith("/AllUsers") for g in grants)


def test_write_acl_is_critical_with_explicit_grants(aws):
    uri = f'uri="{scanner.ALL_USERS}"'
    aws.bucket("open-rw", grants={"GrantRead": uri, "GrantWrite": uri})
    risk = aws.scan()["buckets"][0]["risk"]
    assert (risk["level"], risk["score"]) == ("CRITICAL", 95)


def test_account_level_fix_suggested_when_account_protection_is_off(aws):
    aws.bucket("plain")
    entry = aws.scan()
    assert entry["account_fixes"][0]["command"].startswith(
        f"aws s3control put-public-access-block --account-id {ACCOUNT}")


def test_no_account_level_fix_when_account_protection_is_fully_on(aws):
    aws.bucket("plain")
    aws.account_bpa(BlockPublicAcls=True, IgnorePublicAcls=True,
                    BlockPublicPolicy=True, RestrictPublicBuckets=True)
    assert aws.scan()["account_fixes"] == []
