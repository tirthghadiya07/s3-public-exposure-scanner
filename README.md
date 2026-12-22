# S3 Public Exposure Scanner (v0.4)

Scans every S3 bucket in one or more AWS accounts, decides whether each one is
effectively public, ranks the findings by risk, and prints the AWS CLI commands
that would fix them. It only reads: it never changes anything in your account.

It checks three layers and combines them: the bucket ACL, the bucket policy, and
Block Public Access (bucket level and account level). Bucket ACLs are the layer
that rarely gets audited at scale, so the scanner reports them first.

## Install and run

    pip install boto3
    python s3_exposure_scan.py --profile scanner
    python s3_exposure_scan.py --profile prod --profile staging --profile dev
    python s3_exposure_scan.py --profile scanner --only-risky --fix-commands
    python s3_exposure_scan.py --profile scanner --json > report.json
    python s3_exposure_scan.py --profile scanner --csv report.csv

Options:

- `--profile NAME`   AWS profile. Repeat it to scan several accounts in one run.
                     Without it, the default credentials are used.
- `--region NAME`    Region for the clients.
- `--workers N`      Buckets checked in parallel per account (default 10).
- `--only-risky`     Hide PRIVATE buckets in the table (counts still include them).
- `--fix-commands`   After the table, print the AWS CLI commands that would fix each finding.
- `--json`           Print JSON instead of the table.
- `--csv FILE`       Also write all results to a CSV file.

## Verdicts

- PUBLIC: a public ACL or policy exists and nothing blocks it.
- BLOCKED: a public ACL or policy exists, but Block Public Access neutralises it.
- PRIVATE: no public ACL or policy.
- UNKNOWN: a check failed (see NOTES), so the bucket can't be called safe.

Rules:
- A public ACL (grant to AllUsers or AuthenticatedUsers) is neutralised by IgnorePublicAcls.
- A public policy (AWS `IsPublic` = true) is neutralised by RestrictPublicBuckets.
- A flag counts if it is on at the bucket level or the account level.
- BlockPublicAcls and BlockPublicPolicy only stop NEW public settings. They don't
  neutralise ones that already exist, so they don't change a verdict.

## Risk ranking

Every bucket gets a score from 0 to 100 and a level. The report is sorted by score.

| Situation | Score | Level |
|---|---|---|
| PUBLIC, ACL grants write-capable access (WRITE, WRITE_ACP, FULL_CONTROL) | 95 | CRITICAL |
| PUBLIC, read-only ACL grant | 70 | HIGH |
| PUBLIC, public policy only | 70 | HIGH |
| PUBLIC, ACL and policy both open | +5 | |
| UNKNOWN (a check failed) | 50 | MEDIUM |
| BLOCKED (exposed again if Block Public Access is removed) | 20 | LOW |
| PRIVATE | 0 | NONE |

Levels: 90 and above CRITICAL, 70 HIGH, 40 MEDIUM, 1 LOW, 0 NONE. Scores are capped at 100.
The score is a simple rule of thumb, not a measure of the data inside the bucket. A public
policy's actions are not inspected, so a policy alone never reaches CRITICAL.

## Fix commands

`--fix-commands` prints, for each finding, the commands that would fix it, highest risk first:

- PUBLIC: turn on all four Block Public Access settings for the bucket.
- Public ACL: reset the ACL to private (`put-bucket-acl --acl private`).
- Public policy: `get-bucket-policy`, so you can read it and edit out the public statement
  yourself. The scanner never suggests deleting a policy.
- BLOCKED: the ACL reset only, since Block Public Access is already doing the blocking.
- Account level: if account-wide Block Public Access isn't fully on, one `s3control` command.
- UNKNOWN and PRIVATE buckets get no command.

Each command comes with a caution, for example that turning on Block Public Access also
stops a deliberate static website. The scanner only prints text. It has no code path that
runs a command or writes to AWS, and the tests check that. Bucket names and profile names
are validated before they go into a command, so a strange name can't inject shell text.
Review the commands before you run them.

## Example output

    BUCKET           ACL      POLICY   BPA         VERDICT  RISK         NOTES
    ---------------  -------  -------  ----------  -------  -----------  ----------------
    company-backups  public   private  off         PUBLIC   CRITICAL 95
    marketing-site   public   public   off         PUBLIC   HIGH 75
    audit-logs       error    private  off         UNKNOWN  MEDIUM 50    acl:AccessDenied
    old-uploads      public   private  IgnoreAcls  BLOCKED  LOW 20
    internal-db      private  private  off         PRIVATE  -

With several accounts the table gets an ACCOUNT column, and a failure in one account
(expired login, no access) is reported while the others still run.

## JSON

    {
      "summary": {"buckets": 5, "accounts": 1, "accounts_failed": 0,
                  "by_verdict": {"PUBLIC": 2, "BLOCKED": 1, "UNKNOWN": 1, "PRIVATE": 1},
                  "by_risk": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "NONE": 1}},
      "accounts": [{
        "profile": "prod", "account_id": "111122223333", "error": "",
        "account_bpa": {...}, "account_fixes": [...],
        "buckets": [{
          "bucket": "company-backups", "verdict": "PUBLIC",
          "risk": {"score": 95, "level": "CRITICAL", "reasons": ["ACL grants FULL_CONTROL to AllUsers", "..."]},
          "acl": "public", "acl_grants": [{"group": "AllUsers", "permission": "FULL_CONTROL"}],
          "policy": "private", "notes": [],
          "fixes": [{"description": "...", "command": "aws s3api ...", "caution": "..."}]
        }]
      }]
    }

Buckets inside each account are sorted by risk. The JSON always includes `fixes`, with or
without `--fix-commands`.

## Exit codes

- 0: nothing PUBLIC, nothing UNKNOWN, every account scanned
- 1: at least one PUBLIC bucket
- 2: no account could be scanned
- 3: nothing PUBLIC, but at least one UNKNOWN bucket or one failed account

## IAM permissions (read-only, needed in every scanned account)

    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": [
          "s3:ListAllMyBuckets",
          "s3:GetBucketAcl",
          "s3:GetBucketPolicyStatus",
          "s3:GetBucketPublicAccessBlock",
          "s3:GetAccountPublicAccessBlock"
        ],
        "Resource": "*"
      }]
    }

Running the fix commands needs write permissions (`s3:PutBucketAcl`,
`s3:PutBucketPublicAccessBlock`, `s3:PutAccountPublicAccessBlock`). Give those to a person or
role of your choice, not to the scanner's read-only user.

## Scale and throttling

Buckets are checked in parallel (`--workers`). Each client uses boto3's adaptive retry mode,
and the scanner adds its own retry (4 attempts, 0.5s, 1s, 2s) for throttling errors such as
SlowDown. Other errors, like AccessDenied, are not retried. If throttling persists, the bucket
is reported UNKNOWN, never PRIVATE. The bucket list follows continuation tokens, so large
accounts are listed completely.

## Limitations

- Object-level ACLs and access points are not scanned.
- Only policies AWS evaluates as public count. Cross-account access to a specific account
  is not flagged, and policy actions are not inspected (so a public policy can't be told
  apart as read or write).
- Buckets in other regions rely on boto3's automatic region redirect.
- Scanning an AWS Organization automatically (assuming a role in each member account) is not
  built. You give one profile per account.
- BLOCKED is covered by unit tests and tests against a fake AWS (moto). In one real-account
  test, turning on account-level Block Public Access was followed by the AllUsers grant
  disappearing from the bucket ACL (confirmed with `aws s3api get-bucket-acl`), so the real
  account never produced a BLOCKED row. The cause was not identified; CloudTrail (event name
  PutBucketAcl) would show who or what removed the grant.
- Multi-account scanning was tested with fake accounts and one real account, not with several
  real accounts.
- The risk score is a heuristic. It doesn't know what the bucket holds.

## Tests

    pip install pytest "moto[s3]"
    pytest -q                        # everything
    pytest -q test_s3_exposure_scan.py   # fake clients, no extra packages
    pytest -q test_with_moto.py -v       # real boto3 code against a fake AWS

`test_s3_exposure_scan.py` uses hand-written fake S3 clients. `test_with_moto.py` runs the
real boto3 client code against moto's in-memory AWS. Neither can reach a real account.

## Before you publish a copy

Don't commit access keys, `~/.aws` files, report.csv or report.json from a real account, or
screenshots that show account IDs or bucket names.
