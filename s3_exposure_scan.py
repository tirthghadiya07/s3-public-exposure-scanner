#!/usr/bin/env python3
"""S3 Public Exposure Scanner (v0.4).

For every bucket in one or more AWS accounts, checks three layers and combines
them into an effective verdict:

  1. Bucket ACL            - grants to AllUsers / AuthenticatedUsers
  2. Bucket policy         - AWS's own IsPublic verdict (get_bucket_policy_status)
  3. Block Public Access   - bucket-level and account-level settings

Verdicts:
  PUBLIC   something is open to the public and nothing blocks it
  BLOCKED  a public ACL/policy exists, but Block Public Access neutralises it
  PRIVATE  no public ACL or policy
  UNKNOWN  a check failed, so the bucket cannot be called safe

Each bucket also gets a risk score (0-100) and level (CRITICAL, HIGH, MEDIUM,
LOW, NONE), and the report is ranked by it. For every finding the scanner can
print the AWS CLI commands that would fix it. It NEVER runs them: it only
reads. You review the commands and run them yourself.

Read-only. Required IAM permissions in every scanned account:
  s3:ListAllMyBuckets, s3:GetBucketAcl, s3:GetBucketPolicyStatus,
  s3:GetBucketPublicAccessBlock, s3:GetAccountPublicAccessBlock
(sts:GetCallerIdentity needs no permission.)
"""
import argparse
import csv
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
PUBLIC_GROUPS = {
    ALL_USERS: "AllUsers",
    AUTH_USERS: "AuthenticatedUsers",
}

BPA_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

# Verdicts
PUBLIC = "PUBLIC"
BLOCKED = "BLOCKED"
PRIVATE = "PRIVATE"
UNKNOWN = "UNKNOWN"

# Per-layer states
STATE_PUBLIC = "public"
STATE_PRIVATE = "private"
STATE_ERROR = "error"

# Risk levels
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
NONE = "NONE"
RISK_LEVELS = (CRITICAL, HIGH, MEDIUM, LOW, NONE)

# ACL permissions that let a stranger change things, not only read.
WRITE_PERMISSIONS = {"WRITE", "WRITE_ACP", "FULL_CONTROL"}

# Errors worth retrying: AWS is rate limiting us, the bucket's state is not in doubt.
THROTTLE_CODES = {
    "Throttling",
    "ThrottlingException",
    "SlowDown",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "RequestThrottled",
}
RETRY_ATTEMPTS = 4
RETRY_BASE_DELAY = 0.5

_sleep = time.sleep  # replaced in tests


def error_code(exc):
    """Return the AWS error code from a botocore ClientError (duck-typed)."""
    response = getattr(exc, "response", None) or {}
    return response.get("Error", {}).get("Code", type(exc).__name__)


def with_retry(fn):
    """Call fn(); on a throttling error wait and retry (exponential backoff)."""
    for attempt in range(RETRY_ATTEMPTS):
        try:
            return fn()
        except Exception as exc:
            if error_code(exc) in THROTTLE_CODES and attempt < RETRY_ATTEMPTS - 1:
                _sleep(RETRY_BASE_DELAY * (2 ** attempt))
                continue
            raise


# ---------------------------------------------------------------- ACL layer
def find_public_grants(acl):
    """Return [(group, permission), ...] for grants to public groups."""
    found = []
    for grant in acl.get("Grants", []):
        grantee = grant.get("Grantee", {})
        if grantee.get("Type") != "Group":
            continue
        group = PUBLIC_GROUPS.get(grantee.get("URI"))
        if group:
            found.append((group, grant.get("Permission", "UNKNOWN")))
    return found


def check_acl(s3, name):
    """Return (state, grants, error_code)."""
    try:
        acl = with_retry(lambda: s3.get_bucket_acl(Bucket=name))
    except Exception as exc:
        return STATE_ERROR, [], error_code(exc)
    grants = find_public_grants(acl)
    return (STATE_PUBLIC if grants else STATE_PRIVATE), grants, ""


# ------------------------------------------------------------- policy layer
def check_policy(s3, name):
    """Return (state, error_code) using AWS's IsPublic evaluation."""
    try:
        resp = with_retry(lambda: s3.get_bucket_policy_status(Bucket=name))
    except Exception as exc:
        code = error_code(exc)
        if code == "NoSuchBucketPolicy":  # no policy means nothing public via policy
            return STATE_PRIVATE, ""
        return STATE_ERROR, code
    is_public = resp.get("PolicyStatus", {}).get("IsPublic", False)
    return (STATE_PUBLIC if is_public else STATE_PRIVATE), ""


# -------------------------------------------------- Block Public Access layer
def _bpa_from_call(call):
    """Run a get_public_access_block call. Return (flags_dict | None, error_code)."""
    try:
        resp = with_retry(call)
    except Exception as exc:
        code = error_code(exc)
        if code == "NoSuchPublicAccessBlockConfiguration":
            return {k: False for k in BPA_KEYS}, ""  # nothing configured = nothing blocked
        return None, code
    cfg = resp.get("PublicAccessBlockConfiguration", {})
    return {k: bool(cfg.get(k, False)) for k in BPA_KEYS}, ""


def get_bucket_bpa(s3, name):
    return _bpa_from_call(lambda: s3.get_public_access_block(Bucket=name))


def get_account_bpa(s3control, account_id):
    """Account-level settings. Returns (flags | None, error_code)."""
    if s3control is None or not account_id:
        return None, "NotChecked"
    return _bpa_from_call(lambda: s3control.get_public_access_block(AccountId=account_id))


def effective_flag(flag, *sources):
    """True if any source enables the flag; None if undecidable; else False."""
    values = [src[flag] if src is not None else None for src in sources]
    if any(v is True for v in values):
        return True
    if any(v is None for v in values):
        return None
    return False


# ------------------------------------------------------------------ verdict
def layer_exposure(state, blocked_by):
    """Turn a layer state plus its blocking flag into open/blocked/none/unknown."""
    if state == STATE_PRIVATE:
        return "none"
    if state == STATE_ERROR:
        return "unknown"
    if blocked_by is True:
        return "blocked"
    if blocked_by is False:
        return "open"
    return "unknown"


def verdict_from_exposures(exposures):
    if "open" in exposures:
        return PUBLIC
    if "unknown" in exposures:
        return UNKNOWN
    if "blocked" in exposures:
        return BLOCKED
    return PRIVATE


def compute_verdict(acl_state, policy_state, ignore_acls, restrict_buckets):
    """Combine the layers. IgnorePublicAcls neutralises public ACLs;
    RestrictPublicBuckets neutralises public policies."""
    return verdict_from_exposures([
        layer_exposure(acl_state, ignore_acls),
        layer_exposure(policy_state, restrict_buckets),
    ])


# ------------------------------------------------------------- risk ranking
def risk_level(score):
    if score >= 90:
        return CRITICAL
    if score >= 70:
        return HIGH
    if score >= 40:
        return MEDIUM
    if score >= 1:
        return LOW
    return NONE


def compute_risk(verdict, acl_exposure, policy_exposure, grants, notes):
    """Score a finding from 0 to 100. A simple, explainable heuristic:

      PUBLIC   70 base; +25 if an open ACL grant lets strangers write
               (WRITE, WRITE_ACP, FULL_CONTROL); +5 if both ACL and policy are open
      UNKNOWN  50 (cannot verify, so it is not treated as safe)
      BLOCKED  20 (public setting exists but Block Public Access neutralises it)
      PRIVATE  0

    A public policy's actions are not inspected, so a policy alone cannot reach CRITICAL.
    """
    reasons = []
    score = 0
    if verdict == PUBLIC:
        score = 70
        if acl_exposure == "open":
            by_group = {}
            for g in grants:
                by_group.setdefault(g["group"], set()).add(g["permission"])
            for group in sorted(by_group):
                reasons.append(f"ACL grants {'/'.join(sorted(by_group[group]))} to {group}")
            if any(g["permission"] in WRITE_PERMISSIONS for g in grants):
                score += 25
                reasons.append("write-capable ACL grant: strangers can change data or permissions")
        if policy_exposure == "open":
            reasons.append("bucket policy is public (policy actions not inspected)")
        if acl_exposure == "open" and policy_exposure == "open":
            score += 5
    elif verdict == UNKNOWN:
        score = 50
        reasons.append("could not verify: " + (", ".join(notes) if notes else
                                              "account-level Block Public Access unreadable"))
    elif verdict == BLOCKED:
        score = 20
        reasons.append("public ACL or policy exists but Block Public Access neutralises it; "
                       "exposed again if that protection is removed")
    score = min(score, 100)
    return {"score": score, "level": risk_level(score), "reasons": reasons}


# ------------------------------------------------------------- fix commands
BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
BPA_ALL_ON = "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"


def _profile_arg(label):
    """' --profile X' for a named profile, '' for the default, None if unsafe to print."""
    if label in (None, "", "default"):
        return ""
    if not PROFILE_RE.match(label):
        return None
    return f" --profile {label}"


def _fix(description, command, caution=""):
    return {"description": description, "command": command, "caution": caution}


def build_fixes(res, label):
    """AWS CLI commands that would fix one finding. Text only: never executed.

    Names are validated before they are placed in a command, because the output
    is meant to be copied into a shell.
    """
    if res["verdict"] in (PRIVATE, UNKNOWN):
        return []  # nothing to fix, or not enough information to suggest a command
    prof = _profile_arg(label)
    name = res["bucket"]
    if prof is None or not BUCKET_NAME_RE.match(name):
        return [_fix("Bucket name or profile has unusual characters; fix this one manually.", None)]

    fixes = []
    if res["verdict"] == PUBLIC:
        fixes.append(_fix(
            "Turn on all four Block Public Access settings for the bucket",
            f"aws s3api put-public-access-block --bucket {name} "
            f"--public-access-block-configuration {BPA_ALL_ON}{prof}",
            "Stops ALL public access, including a deliberate static website."))
    if res["acl"] == STATE_PUBLIC:
        fixes.append(_fix(
            "Reset the bucket ACL to private (removes the public grants)",
            f"aws s3api put-bucket-acl --bucket {name} --acl private{prof}",
            "Removes every grant except the owner's; accounts relying on ACL grants lose access."))
    if res["policy"] == STATE_PUBLIC:
        fixes.append(_fix(
            "Read the bucket policy, then edit out or tighten the public statement",
            f"aws s3api get-bucket-policy --bucket {name}{prof}",
            "Read-only. The scanner cannot tell which statement is public, so the edit is manual."))
    return fixes


def build_account_fixes(account_id, account_bpa, label):
    """Account-wide Block Public Access, suggested when it is readable and not fully on."""
    if account_bpa is None or all(account_bpa.get(k) for k in BPA_KEYS):
        return []
    prof = _profile_arg(label)
    if prof is None or not account_id or not ACCOUNT_ID_RE.match(str(account_id)):
        return []
    return [_fix(
        "Turn on all four Block Public Access settings for the whole account",
        f"aws s3control put-public-access-block --account-id {account_id} "
        f"--public-access-block-configuration {BPA_ALL_ON}{prof}",
        "Applies to EVERY bucket in the account, including ones that are public on purpose.")]


# ------------------------------------------------------------------ one bucket
def check_bucket(s3, name, account_bpa):
    """Check one bucket on all layers. Never raises; returns a result dict."""
    notes = []

    acl_state, grants, acl_err = check_acl(s3, name)
    if acl_err:
        notes.append(f"acl:{acl_err}")

    policy_state, policy_err = check_policy(s3, name)
    if policy_err:
        notes.append(f"policy:{policy_err}")

    bucket_bpa, bpa_err = get_bucket_bpa(s3, name)
    if bpa_err:
        notes.append(f"bpa:{bpa_err}")

    ignore_acls = effective_flag("IgnorePublicAcls", bucket_bpa, account_bpa)
    restrict = effective_flag("RestrictPublicBuckets", bucket_bpa, account_bpa)

    acl_exposure = layer_exposure(acl_state, ignore_acls)
    policy_exposure = layer_exposure(policy_state, restrict)
    verdict = verdict_from_exposures([acl_exposure, policy_exposure])
    grant_dicts = [{"group": g, "permission": p} for g, p in grants]
    return {
        "bucket": name,
        "verdict": verdict,
        "risk": compute_risk(verdict, acl_exposure, policy_exposure, grant_dicts, notes),
        "acl": acl_state,
        "acl_grants": grant_dicts,
        "acl_exposure": acl_exposure,
        "policy": policy_state,
        "policy_exposure": policy_exposure,
        "bucket_bpa": bucket_bpa,
        "effective_ignore_public_acls": ignore_acls,
        "effective_restrict_public_buckets": restrict,
        "notes": notes,
    }


# ----------------------------------------------------------------- scanning
def list_all_buckets(s3):
    """Every bucket in the account, following continuation tokens if AWS returns any."""
    buckets = []
    kwargs = {}
    for _ in range(1000):  # hard stop so a misbehaving endpoint cannot loop forever
        resp = with_retry(lambda: s3.list_buckets(**kwargs))
        buckets.extend(resp.get("Buckets", []))
        token = resp.get("ContinuationToken")
        if not token:
            break
        kwargs = {"ContinuationToken": token}
    return buckets


def scan(s3, s3control=None, account_id=None, workers=1):
    """List all buckets of one account and check each one.

    Returns (results, account_info). With workers > 1 buckets are checked in
    parallel; result order always matches the bucket listing order.
    """
    account_bpa, account_err = get_account_bpa(s3control, account_id)
    buckets = list_all_buckets(s3)

    def one(b):
        res = check_bucket(s3, b["Name"], account_bpa)
        created = b.get("CreationDate")
        res["created"] = created.isoformat() if hasattr(created, "isoformat") else None
        return res

    if workers > 1 and len(buckets) > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(one, buckets))
    else:
        results = [one(b) for b in buckets]

    account_info = {"account_id": account_id, "account_bpa": account_bpa, "account_bpa_error": account_err}
    return results, account_info


def scan_account(label, make_clients, workers=1):
    """Scan one account without ever raising. A failure is recorded in entry['error'].

    make_clients() must return (s3, s3control, account_id).
    """
    entry = {
        "profile": label,
        "account_id": None,
        "account_bpa": None,
        "account_bpa_error": "",
        "account_fixes": [],
        "error": "",
        "buckets": [],
    }
    try:
        s3, s3control, account_id = make_clients()
        entry["account_id"] = account_id
        results, info = scan(s3, s3control, account_id, workers)
    except Exception as exc:
        entry["error"] = error_code(exc)
        return entry
    entry["account_bpa"] = info["account_bpa"]
    entry["account_bpa_error"] = info["account_bpa_error"]
    entry["account_fixes"] = build_account_fixes(account_id, info["account_bpa"], label)
    for r in results:
        r["profile"] = label
        r["account_id"] = account_id
        r["fixes"] = build_fixes(r, label)
    entry["buckets"] = results
    return entry


# ------------------------------------------------------------------- output
def bpa_text(res):
    ign = res["effective_ignore_public_acls"]
    rst = res["effective_restrict_public_buckets"]
    parts = []
    if ign is True:
        parts.append("IgnoreAcls")
    if rst is True:
        parts.append("RestrictPolicy")
    if not parts and ign is False and rst is False:
        return "off"
    if ign is None or rst is None:
        parts.append("?")
    return ",".join(parts) if parts else "?"


def risk_text(res):
    r = res["risk"]
    return f"{r['level']} {r['score']}" if r["score"] else "-"


def account_label(row):
    return str(row.get("account_id") or row.get("profile") or "")


def sorted_rows(entries):
    """All buckets from all accounts, highest risk first."""
    rows = [r for e in entries for r in e["buckets"]]
    rows.sort(key=lambda r: (-r["risk"]["score"], account_label(r), r["bucket"]))
    return rows


def _format_table(headers, rows):
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
    lines.extend(fmt.format(*row) for row in rows)
    return "\n".join(lines)


def _counts(rows):
    return {v: sum(1 for r in rows if r["verdict"] == v) for v in (PUBLIC, BLOCKED, UNKNOWN, PRIVATE)}


def _summary(prefix, rows):
    c = _counts(rows)
    return (f"{prefix}{len(rows)} buckets scanned: {c[PUBLIC]} PUBLIC, {c[BLOCKED]} BLOCKED, "
            f"{c[UNKNOWN]} UNKNOWN, {c[PRIVATE]} PRIVATE.")


def print_report(entries, only_risky=False):
    rows = sorted_rows(entries)
    multi = len(entries) > 1
    failed = [e for e in entries if e["error"]]
    shown = [r for r in rows if not (only_risky and r["verdict"] == PRIVATE)]

    if not rows:
        if not failed:
            print("No buckets found.")
    elif not shown:
        print("No risky buckets found.")
    else:
        headers = ["BUCKET", "ACL", "POLICY", "BPA", "VERDICT", "RISK", "NOTES"]
        body = [[r["bucket"], r["acl"], r["policy"], bpa_text(r), r["verdict"], risk_text(r),
                 ", ".join(r["notes"])] for r in shown]
        if multi:
            headers.insert(0, "ACCOUNT")
            for row, r in zip(body, shown):
                row.insert(0, account_label(r))
        print(_format_table(headers, body))

    if rows:
        print()
        if multi:
            for e in entries:
                if not e["error"]:
                    print(_summary(f"[{e['account_id'] or e['profile']}] ", e["buckets"]))
        print(_summary("Total: " if multi else "", rows))
        hidden = len(rows) - len(shown)
        if only_risky and hidden:
            print(f"({hidden} PRIVATE buckets hidden by --only-risky)")

    for e in failed:
        print(f"Account '{e['profile']}' FAILED: {e['error']}. No buckets from it were scanned.")
    for e in entries:
        if not e["error"] and e["account_bpa"] is None:
            print(f"Warning: account-level Block Public Access could not be read for "
                  f"'{e['profile']}' ({e['account_bpa_error']}).")
    if rows:
        print("Not checked: object-level ACLs and access points.")


def print_fix_commands(entries, out=None):
    """Print suggested fix commands, highest risk first. Nothing is executed."""
    out = out or sys.stdout
    rows = [r for r in sorted_rows(entries) if r.get("fixes")]
    account_entries = [e for e in entries if e.get("account_fixes")]
    if not rows and not account_entries:
        print("\nNo fix commands: nothing needs fixing.", file=out)
        return
    print("\nSUGGESTED FIX COMMANDS", file=out)
    print("The scanner never runs these. Read each caution, then run only what you want.", file=out)
    for r in rows:
        risk = r["risk"]
        print(f"\n[{risk['level']} {risk['score']}] {r['bucket']}  (account {account_label(r)})", file=out)
        for reason in risk["reasons"]:
            print(f"  why: {reason}", file=out)
        for i, fx in enumerate(r["fixes"], 1):
            print(f"  {i}. {fx['description']}", file=out)
            if fx["command"]:
                print(f"     {fx['command']}", file=out)
            if fx["caution"]:
                print(f"     Caution: {fx['caution']}", file=out)
    for e in account_entries:
        print(f"\n[ACCOUNT {e['account_id']}] account-level Block Public Access is not fully on", file=out)
        for fx in e["account_fixes"]:
            print(f"  - {fx['description']}", file=out)
            print(f"     {fx['command']}", file=out)
            print(f"     Caution: {fx['caution']}", file=out)


CSV_FIELDS = ["account_id", "profile", "bucket", "verdict", "risk_level", "risk_score", "acl", "policy",
              "bpa", "acl_grants", "notes", "created"]


def write_csv(path, entries):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for r in sorted_rows(entries):
            writer.writerow({
                "account_id": r.get("account_id") or "",
                "profile": r.get("profile") or "",
                "bucket": r["bucket"],
                "verdict": r["verdict"],
                "risk_level": r["risk"]["level"],
                "risk_score": r["risk"]["score"],
                "acl": r["acl"],
                "policy": r["policy"],
                "bpa": bpa_text(r),
                "acl_grants": ";".join(f"{g['group']}:{g['permission']}" for g in r["acl_grants"]),
                "notes": ";".join(r["notes"]),
                "created": r.get("created") or "",
            })


def summarize(entries):
    rows = [r for e in entries for r in e["buckets"]]
    return {
        "buckets": len(rows),
        "accounts": len(entries),
        "accounts_failed": sum(1 for e in entries if e["error"]),
        "by_verdict": _counts(rows),
        "by_risk": {lvl: sum(1 for r in rows if r["risk"]["level"] == lvl) for lvl in RISK_LEVELS},
    }


def build_json(entries):
    """JSON document: a summary plus every account with its buckets, ranked by risk."""
    ranked = []
    for e in entries:
        copy = dict(e)
        copy["buckets"] = sorted(e["buckets"], key=lambda r: (-r["risk"]["score"], r["bucket"]))
        ranked.append(copy)
    return {"summary": summarize(entries), "accounts": ranked}


def exit_code(entries):
    """1 = something PUBLIC, 2 = no account could be scanned,
    3 = nothing PUBLIC but something UNKNOWN or an account failed, 0 = clean."""
    rows = [r for e in entries for r in e["buckets"]]
    if any(r["verdict"] == PUBLIC for r in rows):
        return 1
    if all(e["error"] for e in entries):
        return 2
    if any(r["verdict"] == UNKNOWN for r in rows) or any(e["error"] for e in entries):
        return 3
    return 0


# --------------------------------------------------------------------- CLI
def positive_int(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Scan S3 buckets for effective public exposure.")
    p.add_argument("--profile", action="append", dest="profiles", metavar="PROFILE",
                   help="AWS profile name; repeat to scan several accounts")
    p.add_argument("--region", help="AWS region for the clients")
    p.add_argument("--workers", type=positive_int, default=10,
                   help="buckets checked in parallel per account (default 10)")
    p.add_argument("--only-risky", action="store_true", help="hide PRIVATE buckets in the table")
    p.add_argument("--fix-commands", action="store_true",
                   help="print AWS CLI commands that would fix each finding (never run by the scanner)")
    p.add_argument("--json", action="store_true", help="Output JSON instead of a table")
    p.add_argument("--csv", metavar="FILE", help="Also write the results to a CSV file")
    return p.parse_args(argv)


def make_boto_clients(profile, region, workers):
    """Build (s3, s3control, account_id) for one profile. Imports boto3 lazily."""
    import boto3
    from botocore.config import Config

    cfg = Config(retries={"mode": "adaptive", "max_attempts": 8},
                 max_pool_connections=max(10, workers * 2))
    session = boto3.Session(profile_name=profile, region_name=region)
    s3 = session.client("s3", config=cfg)
    s3control = session.client("s3control", config=cfg)
    account_id = None
    try:
        account_id = session.client("sts").get_caller_identity()["Account"]
    except Exception as exc:
        print(f"Warning: could not get account ID for '{profile or 'default'}' ({error_code(exc)}); "
              "account-level Block Public Access will be skipped.", file=sys.stderr)
    return s3, s3control, account_id


def main(argv=None):
    args = parse_args(argv)
    try:
        import boto3  # noqa: F401  (checked up front for a clear message)
    except ImportError:
        print("boto3 is required: pip install boto3", file=sys.stderr)
        return 2

    labels = args.profiles or [None]
    entries = []
    for profile in labels:
        label = profile or "default"
        entries.append(scan_account(
            label,
            lambda profile=profile: make_boto_clients(profile, args.region, args.workers),
            args.workers,
        ))

    if args.csv:
        write_csv(args.csv, entries)

    if args.json:
        print(json.dumps(build_json(entries), indent=2))
    else:
        print_report(entries, args.only_risky)
        if args.fix_commands:
            print_fix_commands(entries)
        if args.csv:
            print(f"CSV written to {args.csv}")
    return exit_code(entries)


if __name__ == "__main__":
    sys.exit(main())
