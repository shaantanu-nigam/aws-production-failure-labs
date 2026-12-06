# Lab 02: Why AWS S3 `ListBucket` Returns `200 OK` While `GetObject` Crashes `403 AccessDenied`

Before-and-after AWS S3 + Cross-Account KMS JSON policy audit and zero-cost local Node.js policy simulator accompanying the YouTube breakdown by **Shantanu Nigam**.

## Scenario
- **Account B (`222222222222`):** EC2 analytics worker wearing `arn:aws:iam::222222222222:role/AnalyticsWorkerRole`.
- **Account A (`111111111111`):** Private S3 bucket `acme-prod-invoices` encrypted with **SSE-KMS**, accessed over **HTTPS only**.
- **Symptom:** `aws s3 ls` returns **`200 OK`**, yet `aws s3 cp` (`s3:GetObject`) crashes with **`403 AccessDenied`** — and AWS returns the exact same generic `403` error whether the bug is in S3 or KMS.

## Run Locally (`$0` AWS Bill · Zero Dependencies)
Requires Node.js 18+.

```bash
# 1. Run against the buggy config (fails 1/5)
node verify-audit.mjs buggy-s3-kms-audit.json

# 2. Run against the patched config (passes 5/5)
node verify-audit.mjs fixed-s3-kms-audit.json
```

## Files in This Lab
- [`buggy-s3-kms-audit.json`](./buggy-s3-kms-audit.json) — Broken cross-account S3 + KMS config (`1/5` passing).
- [`fixed-s3-kms-audit.json`](./fixed-s3-kms-audit.json) — Least-privilege patched config matching the video (`5/5` passing).
- [`verify-audit.mjs`](./verify-audit.mjs) — Local policy evaluation simulator (`0` external dependencies).

## The 4 Silent Traps Fixed in `fixed-s3-kms-audit.json`
1. **Bucket vs. Object ARN (`/*`)**: Included **both** `arn:aws:s3:::acme-prod-invoices` (`s3:ListBucket`) **and** `arn:aws:s3:::acme-prod-invoices/*` (`s3:GetObject`, `s3:PutObject`).
2. **Backwards HTTPS Rule**: Replaced `Effect: "Allow"` + `Principal: "*"` + `aws:SecureTransport: "true"` with an Explicit **`Deny`** on `Principal: "*"` and `Action: "s3:*"` whenever `aws:SecureTransport` is **`"false"`**.
3. **Uneditable Default KMS Key**: Replaced `alias/aws/s3` (AWS-managed key whose Key Policy cannot be edited cross-account) with a **Customer Managed Key (`CMK`)** + S3 Bucket Key.
4. **Cross-Account KMS Dual-Lock**: Granted least-privilege **`kms:Decrypt`** (never `kms:*`) on **both** Account A's KMS Key Policy (`"Resource": "*"` = this key only) **and** Account B's EC2 IAM Role Policy (pinned to the exact CMK ARN).

## 4-Point Cross-Account S3 Checklist
- Always include both `arn:aws:s3:::bucket` and `arn:aws:s3:::bucket/*` (or split into 2 statements).
- Enforce HTTPS with Explicit `Deny` when `aws:SecureTransport` is `"false"`.
- Use a `CMK` (never `alias/aws/s3`) for cross-account encrypted buckets.
- Allow least-privilege `kms:Decrypt` on **both** accounts.
