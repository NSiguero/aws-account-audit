# aws-account-audit

[![CI](https://github.com/NSiguero/aws-account-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/NSiguero/aws-account-audit/actions/workflows/ci.yml)

A read-only CLI (`aws-audit`) that re-runs, in one command, the checks I did by hand when my AWS bill and its alert emails stopped making sense.

## Quick start

```bash
# Docker: builds the test image and runs the 57 tests (everything is mocked, no AWS account needed)
docker build --target test -t aws-account-audit:test . && docker run --rm aws-account-audit:test

# Native (Python 3.12+)
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -c constraints.txt -e ".[dev]" && pytest
```

To see what a report looks like without an AWS account, read [`docs/sample-report.md`](docs/sample-report.md). It was made by `python examples/demo_report.py` from a fake account built with moto (the account id is redacted).

To audit a real account from Docker, build the small runtime image (no test dependencies) and pass credentials as environment variables:

```bash
docker build --target runtime -t aws-account-audit .
eval "$(aws configure export-credentials --profile myprofile --format env)"   # works for SSO and static keys
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  aws-account-audit --region eu-west-1 --redact
```

Mounting `~/.aws` also works (`-v ~/.aws:/home/app/.aws -e AWS_PROFILE=myprofile`), but not read-only if you use SSO, because the SSO token cache gets refreshed. On Linux the container user is uid 1000, so credential files with mode 0600 owned by another uid will not be readable: use the environment variables, or add `--user "$(id -u):$(id -g)"`.

## 1. Problem

AWS kept sending me emails that felt like noise, while the bill grew about 40 % in three months across 11 production services in 2 regions.
I could not tell which alerts were real, where the money went, or whether production alarms reached anyone.

## 2. What I found

I dug in with the AWS CLI and it took an afternoon. The numbers:

- **Budget below real spend.** The account budget sat well below actual spend, so its 80 %, forecast and 100 % alerts fired every month and meant nothing.
- **Alarms reaching nobody.** 7 of 11 SNS alarm topics had zero confirmed subscribers. Email subscriptions expire unconfirmed after about 3 days. One of those topics belonged to a shop that takes card payments.
- **Untagged cost.** ECS services did not propagate tags, so a large share of the Fargate cost showed up with no project tag.
- **Snapshots nobody deleted.** 161 old manual RDS snapshots.
- **An LB that barely serves traffic.** One load balancer handled about 18 real requests/day while costing as much as a small database.
- **Public IPv4.** 33 public IPv4 addresses at about 3.6 USD each per month.

I fixed all of it by hand. The alarm one is the dangerous kind: nothing looks broken until the day something is.

## 3. Options

- **Click through the console again each quarter.** Cheap now, but I would forget half of it and the next person would not know what to look for.
- **AWS Trusted Advisor / Cost Optimization Hub / Compute Optimizer.** Good, but the useful tiers need a paid support plan or opt-in, and none of them knows that a topic with no confirmed subscriber is a problem for me.
- **A third party FinOps tool.** Needs credentials to the account and costs money, for a handful of checks I already understand.
- **A small script of my own.** Read-only, runs the exact checks above, ranks them by severity and cost, and tells me what to run to fix each one. This is what I chose.

## 4. What I built

`aws-audit` (Python 3.12, boto3). Each check is its own module with one interface (`Check.run(ctx, region) -> list[Finding]`), so adding a check is a new class plus one line in `checks/__init__.py`.

| Check | Looks for |
|---|---|
| `sns` | Topics with zero confirmed subscribers, and pending ones. CRITICAL if a CloudWatch alarm publishes to it |
| `ecs` | Services with `propagateTags` NONE or `enableECSManagedTags` off |
| `rds` | Manual snapshots (instance and Aurora cluster) older than N days: count, GB, estimated cost |
| `budgets` | Budgets whose actual or forecast is above the limit, plus how many of the last 6 full months were over it (the month in progress is left out) |
| `anomaly` | Accounts with no Cost Anomaly Detection subscription |
| `elb` | ALB/NLB with very low traffic over 14 days (CloudWatch, or their whole life if younger) and their fixed monthly fee |
| `ipv4` | Public IPv4 addresses in use (count x price), split by owner, plus idle Elastic IPs |
| `costs` | Last full month by `Project` tag with the untagged share. Skipped if Cost Explorer is not enabled |

Every finding has a severity, the resource, why it matters, an estimated monthly cost when one can be computed, and a fix command or Terraform hint. The report is ranked by severity, then cost.

Design notes:

- **Read-only.** The tool only calls `List*`, `Describe*` and `Get*`. The minimal IAM policy is in [`iam/read-only-policy.json`](iam/read-only-policy.json). One thing is not free: every Cost Explorer `GetCostAndUsage` call is billed by AWS (0.01 USD), and the `costs` check makes one per run (more only if the answer is paged).
- **One failing check never kills the run.** Access denied, a disabled service, a missing permission or an unexpected API response ends up in a "Skipped" list with the reason.
- **A broken login is never a clean report.** The account id is resolved first; no credentials or an expired token exit with code 2. If every check is skipped the exit code is 2 too, so `--fail-on` cannot pass by accident.
- **Prices are a table, not magic numbers.** `config.py` holds approximate list prices; `--prices file.json` overrides them. Thresholds live next to them.
- **Estimates are conservative and labelled.** RDS cost uses allocated GB for instance snapshots (an upper bound, snapshots are incremental); Aurora cluster snapshots are counted but not priced, because they do not report a useful size. LB cost is the hourly fee only. The total can double count when findings overlap, and the report says so.
- **Safe to publish output.** `--redact` masks 12 digit account IDs.

## 5. How I tested it

- **Unit tests with moto** (`pytest`, 57 tests, about 20 to 40 seconds): every check has fixtures built in a mocked account. SNS (with and without alarms, and a pending subscription), ECS (including more than 10 services to cover the DescribeServices batching), RDS (instance and Aurora snapshots, age cutoff, cost math), Budgets, load balancers with CloudWatch metrics, public IPv4 on interfaces and idle Elastic IPs.
- **Stubbed clients where moto has no support**: Cost Explorer (grouping by tag, untagged share, "not enabled" is skipped, year boundary for "last full month"), Cost Anomaly Detection, the ECS managed tags field and the Budgets performance history call (a stub that honours the requested period and pages like the real API, so the test checks that the newest full months are the ones counted).
- **Runner, report and CLI**: ranking, the three output formats, markdown escaping, redaction, exit codes (including no credentials, a missing output folder and every check skipped), bad arguments, and a failing check not stopping the others.
- **Real run**: I ran it against my company's AWS account (2 regions) with the read-only policy above. It ran end to end with no check skipped. The SNS and ECS checks came back clean because I had already fixed those by hand, and the others still reported items worth a look, which is the point of a recheck. That output contains real resource names, so it is not published; [`docs/sample-report.md`](docs/sample-report.md) shows the same format on a fake account.

## 6. Usage

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -c constraints.txt -e ".[dev]"

aws-audit --list-checks
aws-audit --region eu-west-1 --region us-east-1                    # terminal table
aws-audit --region eu-west-1 --format markdown -o report.md --redact
aws-audit --region eu-west-1 --format json --check sns --check ecs
aws-audit --region eu-west-1 --min-severity medium --fail-on high    # exit 1 if any high finding

pytest
ruff check . && ruff format --check . && mypy
```

Useful flags: `--profile`, `--snapshot-age-days 30`, `--lb-low-requests-per-day 100` (both must be above zero), `--tag-key Project`, `--prices prices.json`.
Attach `iam/read-only-policy.json` to the user or role you run it with.

Exit codes: `0` clean (or findings below `--fail-on`), `1` a finding at or above `--fail-on`, `2` the audit could not run (bad arguments, no usable AWS login, unwritable `--output`, or every check skipped).

Limits: the standard `aws` partition only (Budgets and Cost Explorer use the `us-east-1` endpoint, which does not exist in `aws-cn` or `aws-us-gov`). The SNS check only sees CloudWatch alarm actions (alarm, OK and insufficient data); a topic used only by EventBridge rules or Budgets notifications will still be reported as empty.

Dependencies are pinned in `constraints.txt` (generated on `python:3.12.11-slim` from the direct pins in `pyproject.toml`), so Docker and CI builds are reproducible.

Built with Claude Code as a pair programmer.
