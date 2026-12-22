import datetime
import json

import pytest

import s3_exposure_scan as scanner


class FakeClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


def grant_group(uri, perm):
    return {"Grantee": {"Type": "Group", "URI": uri}, "Permission": perm}


OWNER = {"Grantee": {"Type": "CanonicalUser", "ID": "abc"}, "Permission": "FULL_CONTROL"}
PRIVATE_ACL = {"Grants": [OWNER]}
PUBLIC_ACL = {"Grants": [OWNER, grant_group(scanner.ALL_USERS, "READ")]}


def bpa(**flags):
    """Build a PublicAccessBlockConfiguration response."""
    return {"PublicAccessBlockConfiguration": flags}


NO_BPA = FakeClientError("NoSuchPublicAccessBlockConfiguration")
NO_POLICY = FakeClientError("NoSuchBucketPolicy")


class FakeS3:
    """Each bucket: dict with optional keys acl, policy (IsPublic bool or Exception), bpa."""

    def __init__(self, buckets):
        self.buckets = buckets

    def _get(self, name, key, default):
        value = self.buckets[name].get(key, default)
        if isinstance(value, Exception):
            raise value
        return value

    def list_buckets(self):
        now = datetime.datetime(2024, 1, 1)
        return {"Buckets": [{"Name": n, "CreationDate": now} for n in self.buckets]}

    def get_bucket_acl(self, Bucket):
        return self._get(Bucket, "acl", PRIVATE_ACL)

    def get_bucket_policy_status(self, Bucket):
        value = self._get(Bucket, "policy", NO_POLICY)
        return {"PolicyStatus": {"IsPublic": value}} if isinstance(value, bool) else value

    def get_public_access_block(self, Bucket):
        return self._get(Bucket, "bpa", NO_BPA)


class FakeS3Control:
    def __init__(self, result):
        self.result = result

    def get_public_access_block(self, AccountId):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def run(buckets, account=NO_BPA):
    results, info = scanner.scan(FakeS3(buckets), FakeS3Control(account), "111122223333")
    return {r["bucket"]: r for r in results}, info


# ------------------------------------------------------------- verdict cases
def test_private_everything():
    res, _ = run({"b": {}})
    assert res["b"]["verdict"] == scanner.PRIVATE


def test_public_acl_no_bpa_is_public():
    res, _ = run({"b": {"acl": PUBLIC_ACL}})
    assert res["b"]["verdict"] == scanner.PUBLIC
    assert res["b"]["acl_grants"] == [{"group": "AllUsers", "permission": "READ"}]


def test_public_acl_with_bucket_ignore_acls_is_blocked():
    res, _ = run({"b": {"acl": PUBLIC_ACL, "bpa": bpa(IgnorePublicAcls=True)}})
    assert res["b"]["verdict"] == scanner.BLOCKED


def test_public_acl_with_account_ignore_acls_is_blocked():
    res, _ = run({"b": {"acl": PUBLIC_ACL}}, account=bpa(IgnorePublicAcls=True))
    assert res["b"]["verdict"] == scanner.BLOCKED


def test_block_public_acls_alone_does_not_neutralise_existing_acl():
    # BlockPublicAcls only stops NEW public ACLs; an existing one stays effective.
    res, _ = run({"b": {"acl": PUBLIC_ACL, "bpa": bpa(BlockPublicAcls=True)}})
    assert res["b"]["verdict"] == scanner.PUBLIC


def test_public_policy_no_bpa_is_public():
    res, _ = run({"b": {"policy": True}})
    assert res["b"]["verdict"] == scanner.PUBLIC
    assert res["b"]["acl"] == scanner.STATE_PRIVATE and res["b"]["policy"] == scanner.STATE_PUBLIC


def test_public_policy_with_restrict_public_buckets_is_blocked():
    res, _ = run({"b": {"policy": True, "bpa": bpa(RestrictPublicBuckets=True)}})
    assert res["b"]["verdict"] == scanner.BLOCKED


def test_block_public_policy_alone_does_not_neutralise_existing_policy():
    res, _ = run({"b": {"policy": True, "bpa": bpa(BlockPublicPolicy=True)}})
    assert res["b"]["verdict"] == scanner.PUBLIC


def test_ignore_acls_does_not_hide_a_public_policy():
    res, _ = run({"b": {"policy": True, "bpa": bpa(IgnorePublicAcls=True)}})
    assert res["b"]["verdict"] == scanner.PUBLIC


def test_private_policy_status_false_is_private():
    res, _ = run({"b": {"policy": False}})
    assert res["b"]["verdict"] == scanner.PRIVATE


def test_authenticated_users_acl_is_public():
    acl = {"Grants": [grant_group(scanner.AUTH_USERS, "WRITE")]}
    res, _ = run({"b": {"acl": acl}})
    assert res["b"]["verdict"] == scanner.PUBLIC


def test_log_delivery_group_is_not_public():
    acl = {"Grants": [grant_group("http://acs.amazonaws.com/groups/s3/LogDelivery", "WRITE")]}
    res, _ = run({"b": {"acl": acl}})
    assert res["b"]["verdict"] == scanner.PRIVATE


# ------------------------------------------------------------ error handling
def test_acl_error_without_other_exposure_is_unknown():
    res, _ = run({"b": {"acl": FakeClientError("AccessDenied")}})
    assert res["b"]["verdict"] == scanner.UNKNOWN
    assert "acl:AccessDenied" in res["b"]["notes"]


def test_acl_error_but_policy_open_is_still_public():
    res, _ = run({"b": {"acl": FakeClientError("AccessDenied"), "policy": True}})
    assert res["b"]["verdict"] == scanner.PUBLIC


def test_policy_error_is_unknown():
    res, _ = run({"b": {"policy": FakeClientError("AccessDenied")}})
    assert res["b"]["verdict"] == scanner.UNKNOWN


def test_bucket_bpa_error_makes_public_acl_unknown():
    res, _ = run({"b": {"acl": PUBLIC_ACL, "bpa": FakeClientError("AccessDenied")}})
    assert res["b"]["verdict"] == scanner.UNKNOWN


def test_bucket_bpa_error_but_account_blocks_is_blocked():
    res, _ = run({"b": {"acl": PUBLIC_ACL, "bpa": FakeClientError("AccessDenied")}},
                 account=bpa(IgnorePublicAcls=True))
    assert res["b"]["verdict"] == scanner.BLOCKED


def test_account_bpa_error_makes_public_acl_unknown():
    res, info = run({"b": {"acl": PUBLIC_ACL}}, account=FakeClientError("AccessDenied"))
    assert res["b"]["verdict"] == scanner.UNKNOWN
    assert info["account_bpa"] is None and info["account_bpa_error"] == "AccessDenied"


def test_account_bpa_not_checked_without_account_id():
    results, info = scanner.scan(FakeS3({"b": {"acl": PUBLIC_ACL}}), None, None)
    assert results[0]["verdict"] == scanner.UNKNOWN
    assert info["account_bpa_error"] == "NotChecked"


def test_private_bucket_stays_private_when_account_bpa_unreadable():
    res, _ = run({"b": {}}, account=FakeClientError("AccessDenied"))
    assert res["b"]["verdict"] == scanner.PRIVATE


def test_one_failing_bucket_does_not_stop_scan():
    res, _ = run({
        "denied": {"acl": FakeClientError("AccessDenied")},
        "open": {"acl": PUBLIC_ACL},
    })
    assert res["denied"]["verdict"] == scanner.UNKNOWN
    assert res["open"]["verdict"] == scanner.PUBLIC


def test_no_buckets():
    results, _ = scanner.scan(FakeS3({}), FakeS3Control(NO_BPA), "1")
    assert results == []


# ------------------------------------------------------------------- output
def account_entry(label, buckets, account=NO_BPA, account_id="111122223333", workers=1):
    """Scan a fake account through the same path main() uses."""
    return scanner.scan_account(
        label, lambda: (FakeS3(buckets), FakeS3Control(account), account_id), workers)


def failing_entry(label, code="ExpiredToken"):
    def make():
        raise FakeClientError(code)
    return scanner.scan_account(label, make)


def test_table_output(capsys):
    entry = account_entry("prod", {
        "open": {"acl": PUBLIC_ACL},
        "blocked": {"acl": PUBLIC_ACL, "bpa": bpa(IgnorePublicAcls=True)},
        "private": {}})
    scanner.print_report([entry])
    out = capsys.readouterr().out
    assert "VERDICT" in out and "ACCOUNT" not in out  # single account: no account column
    assert "3 buckets scanned: 1 PUBLIC, 1 BLOCKED, 0 UNKNOWN, 1 PRIVATE." in out
    assert "IgnoreAcls" in out


def test_table_warns_when_account_bpa_unreadable(capsys):
    entry = account_entry("prod", {"b": {}}, account=FakeClientError("AccessDenied"))
    scanner.print_report([entry])
    assert "account-level Block Public Access could not be read" in capsys.readouterr().out


def test_results_are_json_serialisable():
    entry = account_entry("prod", {"b": {"acl": PUBLIC_ACL}})
    json.dumps({"accounts": [entry, failing_entry("dev")]})


# ------------------------------------------------------- parallel scanning
def many_buckets(n=40):
    buckets = {}
    for i in range(n):
        if i % 4 == 0:
            buckets[f"b{i:02d}"] = {"acl": PUBLIC_ACL}
        elif i % 4 == 1:
            buckets[f"b{i:02d}"] = {"policy": True, "bpa": bpa(RestrictPublicBuckets=True)}
        elif i % 4 == 2:
            buckets[f"b{i:02d}"] = {"acl": FakeClientError("AccessDenied")}
        else:
            buckets[f"b{i:02d}"] = {}
    return buckets


def test_parallel_results_equal_sequential_and_keep_order():
    buckets = many_buckets()
    seq, _ = scanner.scan(FakeS3(buckets), FakeS3Control(NO_BPA), "1", workers=1)
    par, _ = scanner.scan(FakeS3(buckets), FakeS3Control(NO_BPA), "1", workers=8)
    assert par == seq
    assert [r["bucket"] for r in par] == list(buckets)


def test_workers_must_be_positive():
    with pytest.raises(SystemExit):
        scanner.parse_args(["--workers", "0"])
    assert scanner.parse_args([]).workers == 10


# ------------------------------------------------------------ throttle retry
class ThrottlingS3(FakeS3):
    def __init__(self, buckets, fail_times, code="SlowDown"):
        super().__init__(buckets)
        self.fail_times = fail_times
        self.code = code
        self.acl_calls = 0

    def get_bucket_acl(self, Bucket):
        self.acl_calls += 1
        if self.acl_calls <= self.fail_times:
            raise FakeClientError(self.code)
        return super().get_bucket_acl(Bucket)


@pytest.fixture
def no_sleep(monkeypatch):
    delays = []
    monkeypatch.setattr(scanner, "_sleep", delays.append)
    return delays


def test_throttling_is_retried_and_does_not_leave_unknown(no_sleep):
    s3 = ThrottlingS3({"b": {"acl": PUBLIC_ACL}}, fail_times=2)
    results, _ = scanner.scan(s3, FakeS3Control(NO_BPA), "1")
    assert results[0]["verdict"] == scanner.PUBLIC
    assert s3.acl_calls == 3
    assert no_sleep == [0.5, 1.0]  # exponential backoff


def test_persistent_throttling_ends_unknown_after_limited_attempts(no_sleep):
    s3 = ThrottlingS3({"b": {}}, fail_times=99)
    results, _ = scanner.scan(s3, FakeS3Control(NO_BPA), "1")
    assert results[0]["verdict"] == scanner.UNKNOWN
    assert "acl:SlowDown" in results[0]["notes"]
    assert s3.acl_calls == scanner.RETRY_ATTEMPTS


def test_non_throttling_errors_are_not_retried(no_sleep):
    s3 = ThrottlingS3({"b": {}}, fail_times=99, code="AccessDenied")
    scanner.scan(s3, FakeS3Control(NO_BPA), "1")
    assert s3.acl_calls == 1 and no_sleep == []


# ---------------------------------------------------------- multiple accounts
def test_failing_account_does_not_stop_others():
    entries = [
        account_entry("prod", {"open": {"acl": PUBLIC_ACL}}, account_id="111"),
        failing_entry("dev"),
        account_entry("stage", {"ok": {}}, account_id="333"),
    ]
    assert entries[1]["error"] == "ExpiredToken" and entries[1]["buckets"] == []
    assert entries[0]["buckets"][0]["account_id"] == "111"
    assert entries[2]["buckets"][0]["verdict"] == scanner.PRIVATE


def test_multi_account_table_has_account_column_and_sorts_public_first(capsys):
    entries = [
        account_entry("a", {"aaa-private": {}}, account_id="111"),
        account_entry("b", {"zzz-open": {"acl": PUBLIC_ACL}}, account_id="222"),
        failing_entry("dev"),
    ]
    scanner.print_report(entries)
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0].startswith("ACCOUNT")
    assert "zzz-open" in lines[2] and "aaa-private" in lines[3]  # PUBLIC row first
    assert "[111] 1 buckets scanned" in out and "[222] 1 buckets scanned" in out
    assert "Total: 2 buckets scanned: 1 PUBLIC, 0 BLOCKED, 0 UNKNOWN, 1 PRIVATE." in out
    assert "Account 'dev' FAILED: ExpiredToken" in out


def test_account_that_failed_is_not_reported_as_clean(capsys):
    scanner.print_report([failing_entry("dev")])
    out = capsys.readouterr().out
    assert "FAILED" in out and "No buckets found" not in out


def test_account_label_falls_back_to_profile_without_account_id(capsys):
    entries = [account_entry("prod", {"b": {}}, account_id=None),
               account_entry("dev", {"c": {}}, account_id="222")]
    scanner.print_report(entries)
    assert "prod" in capsys.readouterr().out


def test_parse_args_repeatable_profile():
    args = scanner.parse_args(["--profile", "a", "--profile", "b", "--workers", "5", "--only-risky"])
    assert args.profiles == ["a", "b"] and args.workers == 5 and args.only_risky


# ------------------------------------------------------------- only-risky, csv
def test_only_risky_hides_private_but_counts_them(capsys):
    entry = account_entry("prod", {"open": {"acl": PUBLIC_ACL}, "quiet": {}})
    scanner.print_report([entry], only_risky=True)
    out = capsys.readouterr().out
    assert "open" in out and "quiet" not in out
    assert "2 buckets scanned: 1 PUBLIC" in out
    assert "1 PRIVATE buckets hidden by --only-risky" in out


def test_only_risky_with_nothing_risky(capsys):
    scanner.print_report([account_entry("prod", {"quiet": {}})], only_risky=True)
    assert "No risky buckets found." in capsys.readouterr().out


def test_csv_written_with_expected_columns_and_order(tmp_path):
    entries = [account_entry("prod", {"quiet": {}, "open": {"acl": PUBLIC_ACL}}, account_id="111")]
    path = tmp_path / "report.csv"
    scanner.write_csv(str(path), entries)
    import csv as csvmod
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csvmod.DictReader(fh))
    assert list(rows[0].keys()) == scanner.CSV_FIELDS
    assert [r["bucket"] for r in rows] == ["open", "quiet"]  # PUBLIC first
    assert rows[0]["verdict"] == "PUBLIC" and rows[0]["acl_grants"] == "AllUsers:READ"
    assert rows[0]["account_id"] == "111" and rows[0]["profile"] == "prod"


# ----------------------------------------------------------------- exit codes
def test_exit_codes():
    clean = account_entry("a", {"b": {}})
    public = account_entry("a", {"b": {"acl": PUBLIC_ACL}})
    unknown = account_entry("a", {"b": {"acl": FakeClientError("AccessDenied")}})
    assert scanner.exit_code([clean]) == 0
    assert scanner.exit_code([public]) == 1
    assert scanner.exit_code([unknown]) == 3
    assert scanner.exit_code([clean, failing_entry("x")]) == 3   # partial failure
    assert scanner.exit_code([failing_entry("x")]) == 2          # nothing scanned
    assert scanner.exit_code([public, failing_entry("x")]) == 1  # PUBLIC wins


@pytest.mark.parametrize("acl,policy,ign,rst,expected", [
    ("public", "private", False, False, "PUBLIC"),
    ("public", "private", True, False, "BLOCKED"),
    ("private", "public", False, False, "PUBLIC"),
    ("private", "public", False, True, "BLOCKED"),
    ("private", "private", False, False, "PRIVATE"),
    ("public", "private", None, False, "UNKNOWN"),
    ("public", "public", True, False, "PUBLIC"),
    ("public", "public", True, True, "BLOCKED"),
])
def test_compute_verdict_table(acl, policy, ign, rst, expected):
    assert scanner.compute_verdict(acl, policy, ign, rst) == expected


# ================================================================ v0.4 additions
import inspect  # noqa: E402


def risk_of(buckets, account=NO_BPA):
    """name -> risk dict for a fake account."""
    entry = account_entry("prod", buckets, account=account)
    return {r["bucket"]: r["risk"] for r in entry["buckets"]}


# ------------------------------------------------------------ risk ranking
def test_public_read_acl_is_high_70():
    risk = risk_of({"openbucket": {"acl": PUBLIC_ACL}})["openbucket"]
    assert (risk["level"], risk["score"]) == (scanner.HIGH, 70)
    assert risk["reasons"] == ["ACL grants READ to AllUsers"]


@pytest.mark.parametrize("perm", ["WRITE", "WRITE_ACP", "FULL_CONTROL"])
def test_write_capable_acl_is_critical(perm):
    acl = {"Grants": [OWNER, grant_group(scanner.ALL_USERS, perm)]}
    risk = risk_of({"openbucket": {"acl": acl}})["openbucket"]
    assert (risk["level"], risk["score"]) == (scanner.CRITICAL, 95)
    assert any("write-capable" in r for r in risk["reasons"])


def test_read_acp_alone_is_not_treated_as_write():
    acl = {"Grants": [grant_group(scanner.ALL_USERS, "READ_ACP")]}
    assert risk_of({"openbucket": {"acl": acl}})["openbucket"]["score"] == 70


def test_authenticated_users_read_is_high():
    acl = {"Grants": [grant_group(scanner.AUTH_USERS, "READ")]}
    risk = risk_of({"openbucket": {"acl": acl}})["openbucket"]
    assert risk["level"] == scanner.HIGH
    assert risk["reasons"] == ["ACL grants READ to AuthenticatedUsers"]


def test_public_policy_only_is_high_and_never_critical():
    risk = risk_of({"openbucket": {"policy": True}})["openbucket"]
    assert (risk["level"], risk["score"]) == (scanner.HIGH, 70)
    assert "policy actions not inspected" in risk["reasons"][0]


def test_acl_and_policy_both_open_adds_5():
    assert risk_of({"openbucket": {"acl": PUBLIC_ACL, "policy": True}})["openbucket"]["score"] == 75


def test_write_acl_plus_policy_is_capped_at_100():
    acl = {"Grants": [grant_group(scanner.ALL_USERS, "FULL_CONTROL")]}
    assert risk_of({"openbucket": {"acl": acl, "policy": True}})["openbucket"]["score"] == 100


def test_unknown_is_medium_and_blocked_is_low_and_private_is_none():
    risks = risk_of({
        "unknownone": {"acl": FakeClientError("AccessDenied")},
        "blockedone": {"acl": PUBLIC_ACL, "bpa": bpa(IgnorePublicAcls=True)},
        "privateone": {},
    })
    assert (risks["unknownone"]["level"], risks["unknownone"]["score"]) == (scanner.MEDIUM, 50)
    assert "acl:AccessDenied" in risks["unknownone"]["reasons"][0]
    assert (risks["blockedone"]["level"], risks["blockedone"]["score"]) == (scanner.LOW, 20)
    assert (risks["privateone"]["level"], risks["privateone"]["score"]) == (scanner.NONE, 0)
    assert risks["privateone"]["reasons"] == []


def test_unknown_because_account_bpa_unreadable_has_a_reason():
    risk = risk_of({"openbucket": {"acl": PUBLIC_ACL}}, account=FakeClientError("AccessDenied"))["openbucket"]
    assert risk["level"] == scanner.MEDIUM
    assert "account-level Block Public Access unreadable" in risk["reasons"][0]


@pytest.mark.parametrize("score,level", [
    (100, "CRITICAL"), (90, "CRITICAL"), (89, "HIGH"), (70, "HIGH"), (69, "MEDIUM"),
    (40, "MEDIUM"), (39, "LOW"), (1, "LOW"), (0, "NONE")])
def test_risk_level_boundaries(score, level):
    assert scanner.risk_level(score) == level


def test_report_is_ranked_critical_first():
    write = {"Grants": [grant_group(scanner.ALL_USERS, "WRITE")]}
    entry = account_entry("prod", {
        "aaa-private": {},
        "bbb-blocked": {"acl": PUBLIC_ACL, "bpa": bpa(IgnorePublicAcls=True)},
        "ccc-unknown": {"acl": FakeClientError("AccessDenied")},
        "ddd-read": {"acl": PUBLIC_ACL},
        "eee-write": {"acl": write},
    })
    order = [r["bucket"] for r in scanner.sorted_rows([entry])]
    assert order == ["eee-write", "ddd-read", "ccc-unknown", "bbb-blocked", "aaa-private"]


def test_table_shows_risk_column(capsys):
    scanner.print_report([account_entry("prod", {"openbucket": {"acl": PUBLIC_ACL}, "quiet": {}})])
    out = capsys.readouterr().out
    assert "RISK" in out.splitlines()[0]
    assert "HIGH 70" in out


# -------------------------------------------------------------- fix commands
def fixes_of(buckets, label="default", account=NO_BPA, account_id="111122223333"):
    entry = scanner.scan_account(
        label, lambda: (FakeS3(buckets), FakeS3Control(account), account_id))
    return {r["bucket"]: r["fixes"] for r in entry["buckets"]}, entry


def commands(fixes):
    return [f["command"] for f in fixes]


def test_public_acl_gets_block_public_access_and_acl_reset_commands():
    fixes, _ = fixes_of({"openbucket": {"acl": PUBLIC_ACL}})
    cmds = commands(fixes["openbucket"])
    assert cmds[0] == ("aws s3api put-public-access-block --bucket openbucket "
                       "--public-access-block-configuration "
                       "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
    assert cmds[1] == "aws s3api put-bucket-acl --bucket openbucket --acl private"
    assert len(cmds) == 2


def test_every_fix_has_a_description_and_a_caution_when_it_has_a_command():
    fixes, _ = fixes_of({"openbucket": {"acl": PUBLIC_ACL, "policy": True}})
    for fx in fixes["openbucket"]:
        assert fx["description"] and fx["caution"] and fx["command"]


def test_public_policy_gets_block_public_access_and_policy_review():
    fixes, _ = fixes_of({"openbucket": {"policy": True}})
    cmds = commands(fixes["openbucket"])
    assert cmds[0].startswith("aws s3api put-public-access-block --bucket openbucket")
    assert cmds[1] == "aws s3api get-bucket-policy --bucket openbucket"
    assert not any("delete-bucket-policy" in c for c in cmds)  # never suggest deleting a policy
    assert not any("put-bucket-acl" in c for c in cmds)


def test_blocked_bucket_gets_cleanup_but_not_block_public_access():
    fixes, _ = fixes_of({"legacy": {"acl": PUBLIC_ACL, "bpa": bpa(IgnorePublicAcls=True)}})
    assert commands(fixes["legacy"]) == ["aws s3api put-bucket-acl --bucket legacy --acl private"]


def test_private_and_unknown_buckets_get_no_commands():
    fixes, _ = fixes_of({"quiet": {}, "unknownone": {"acl": FakeClientError("AccessDenied")}})
    assert fixes == {"quiet": [], "unknownone": []}


def test_named_profile_is_added_to_every_command_and_default_is_not():
    named, _ = fixes_of({"openbucket": {"acl": PUBLIC_ACL}}, label="prod")
    assert all(c.endswith(" --profile prod") for c in commands(named["openbucket"]))
    default, _ = fixes_of({"openbucket": {"acl": PUBLIC_ACL}}, label="default")
    assert not any("--profile" in c for c in commands(default["openbucket"]))


def test_unusual_profile_name_produces_no_command():
    fixes, _ = fixes_of({"openbucket": {"acl": PUBLIC_ACL}}, label="prod; rm -rf /")
    assert commands(fixes["openbucket"]) == [None]
    assert "manually" in fixes["openbucket"][0]["description"]


@pytest.mark.parametrize("name", ["ab", "Has-Upper", "has space", "semi;colon", "-leading", "trailing-",
                                  "dollar$(x)", "a" * 64])
def test_unsafe_or_invalid_bucket_names_produce_no_command(name):
    res = {"bucket": name, "verdict": scanner.PUBLIC, "acl": "public", "policy": "private"}
    fixes = scanner.build_fixes(res, "default")
    assert commands(fixes) == [None]


@pytest.mark.parametrize("name", ["abc", "my.bucket-1", "a" * 63, "123"])
def test_valid_bucket_names_are_accepted(name):
    res = {"bucket": name, "verdict": scanner.PUBLIC, "acl": "public", "policy": "private"}
    assert all(commands(scanner.build_fixes(res, "default")))


def test_account_level_fix_when_not_fully_on():
    _, entry = fixes_of({"quiet": {}}, account=NO_BPA)
    assert commands(entry["account_fixes"]) == [
        "aws s3control put-public-access-block --account-id 111122223333 "
        "--public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"]
    assert "EVERY bucket" in entry["account_fixes"][0]["caution"]


def test_account_level_fix_when_partly_on():
    _, entry = fixes_of({"quiet": {}}, account=bpa(BlockPublicAcls=True, IgnorePublicAcls=True))
    assert len(entry["account_fixes"]) == 1


def test_no_account_level_fix_when_fully_on_or_unreadable():
    on = bpa(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)
    assert fixes_of({"quiet": {}}, account=on)[1]["account_fixes"] == []
    assert fixes_of({"quiet": {}}, account=FakeClientError("AccessDenied"))[1]["account_fixes"] == []


def test_no_account_level_fix_for_a_malformed_account_id():
    _, entry = fixes_of({"quiet": {}}, account_id="123; rm -rf /")
    assert entry["account_fixes"] == []


def test_print_fix_commands_output(capsys):
    write = {"Grants": [grant_group(scanner.ALL_USERS, "WRITE")]}
    entry = scanner.scan_account("prod", lambda: (
        FakeS3({"quiet": {}, "readbucket": {"acl": PUBLIC_ACL}, "writebucket": {"acl": write}}),
        FakeS3Control(NO_BPA), "111122223333"))
    scanner.print_fix_commands([entry])
    out = capsys.readouterr().out
    assert "SUGGESTED FIX COMMANDS" in out and "never runs these" in out
    assert out.index("writebucket") < out.index("readbucket")  # highest risk first
    assert "[CRITICAL 95] writebucket" in out and "[HIGH 70] readbucket" in out
    assert "why: write-capable ACL grant" in out
    assert "aws s3api put-bucket-acl --bucket readbucket --acl private --profile prod" in out
    assert "quiet" not in out
    assert "[ACCOUNT 111122223333]" in out


def test_print_fix_commands_when_nothing_to_fix(capsys):
    on = bpa(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)
    scanner.print_fix_commands([account_entry("prod", {"quiet": {}}, account=on)])
    assert "nothing needs fixing" in capsys.readouterr().out


def test_scanner_never_runs_commands():
    source = inspect.getsource(scanner)
    for forbidden in ("subprocess", "os.system", "os.popen", "Popen"):
        assert forbidden not in source
    assert scanner.parse_args(["--fix-commands"]).fix_commands is True


def test_scanner_only_calls_read_apis():
    source = inspect.getsource(scanner)
    for write_call in ("put_bucket_acl(", "put_public_access_block(", "delete_bucket", "put_bucket_policy("):
        assert write_call not in source


# ------------------------------------------------------------------- JSON
def test_json_has_summary_and_ranked_buckets_with_risk_and_fixes():
    entries = [
        account_entry("prod", {"quiet": {}, "openbucket": {"acl": PUBLIC_ACL}}),
        failing_entry("dev"),
    ]
    doc = scanner.build_json(entries)
    json.dumps(doc)  # must be serialisable
    assert doc["summary"]["buckets"] == 2 and doc["summary"]["accounts"] == 2
    assert doc["summary"]["accounts_failed"] == 1
    assert doc["summary"]["by_verdict"] == {"PUBLIC": 1, "BLOCKED": 0, "UNKNOWN": 0, "PRIVATE": 1}
    assert doc["summary"]["by_risk"]["HIGH"] == 1 and doc["summary"]["by_risk"]["NONE"] == 1
    buckets = doc["accounts"][0]["buckets"]
    assert [b["bucket"] for b in buckets] == ["openbucket", "quiet"]  # ranked
    assert buckets[0]["risk"] == {"score": 70, "level": "HIGH", "reasons": ["ACL grants READ to AllUsers"]}
    assert buckets[0]["fixes"][0]["command"].startswith("aws s3api put-public-access-block")
    assert doc["accounts"][1]["error"] == "ExpiredToken"


def test_build_json_does_not_reorder_the_original_entries():
    entry = account_entry("prod", {"aaa": {}, "zzz": {"acl": PUBLIC_ACL}})
    before = [r["bucket"] for r in entry["buckets"]]
    scanner.build_json([entry])
    assert [r["bucket"] for r in entry["buckets"]] == before


def test_csv_has_risk_columns_and_ranked_rows(tmp_path):
    entry = account_entry("prod", {"quiet": {}, "openbucket": {"acl": PUBLIC_ACL}})
    path = tmp_path / "r.csv"
    scanner.write_csv(str(path), [entry])
    import csv as csvmod
    with open(path, newline="", encoding="utf-8") as fh:
        rows = list(csvmod.DictReader(fh))
    assert rows[0]["bucket"] == "openbucket"
    assert (rows[0]["risk_level"], rows[0]["risk_score"]) == ("HIGH", "70")
    assert (rows[1]["risk_level"], rows[1]["risk_score"]) == ("NONE", "0")


# -------------------------------------------------------------- pagination
class PagedS3(FakeS3):
    """list_buckets returns pages of 2, linked by ContinuationToken."""

    def __init__(self, buckets):
        super().__init__(buckets)
        self.calls = []

    def list_buckets(self, **kwargs):
        self.calls.append(kwargs)
        names = list(self.buckets)
        start = int(kwargs.get("ContinuationToken", 0))
        page = names[start:start + 2]
        resp = {"Buckets": [{"Name": n, "CreationDate": datetime.datetime(2024, 1, 1)} for n in page]}
        if start + 2 < len(names):
            resp["ContinuationToken"] = str(start + 2)
        return resp


def test_all_pages_of_buckets_are_scanned():
    s3 = PagedS3({f"bucket-{i}": {} for i in range(5)})
    results, _ = scanner.scan(s3, FakeS3Control(NO_BPA), "1")
    assert [r["bucket"] for r in results] == [f"bucket-{i}" for i in range(5)]
    assert s3.calls == [{}, {"ContinuationToken": "2"}, {"ContinuationToken": "4"}]


def test_endless_continuation_tokens_cannot_loop_forever():
    class Endless(FakeS3):
        def list_buckets(self, **kwargs):
            return {"Buckets": [], "ContinuationToken": "again"}

    assert scanner.list_all_buckets(Endless({})) == []  # stops at the page limit
