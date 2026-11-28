# Lab 01: Why `"Resource": "*"` on AWS `iam:PassRole` Gives Developers Full Admin

Before-and-after AWS IAM JSON policy audit accompanying the YouTube breakdown by **Shantanu Nigam**.

## Scenario
A junior CI deployer user (`ci-billing-deployer`) needs to deploy a billing AWS Lambda function (`billing-invoice-reader`) that reads invoice PDFs from `arn:aws:s3:::acme-billing-invoices/*` using `BillingLambdaExecutionRole`.

## Files in This Lab
- [`buggy-deploy-audit.json`](./buggy-deploy-audit.json) — The PR that looks harmless (zero `iam:CreateUser` or `iam:AttachUserPolicy`), yet hides **4 production security/functional bugs**.
- [`fixed-deploy-audit.json`](./fixed-deploy-audit.json) — The least-privilege, defense-in-depth production patch.

## The 4 Bugs Fixed in `fixed-deploy-audit.json`
1. **Wildcard `iam:PassRole` (`"Resource": "*"`)**: Scoped strictly to `arn:aws:iam::111122223333:role/BillingLambdaExecutionRole` + added Caller Lock `Condition`: `"iam:PassedToService": "lambda.amazonaws.com"`.
2. **Over-broad `lambda:*` on `"*"`**: Replaced with exact deploy actions (`lambda:CreateFunction`, `lambda:UpdateFunctionCode`, `lambda:UpdateFunctionConfiguration`) scoped strictly to `billing-invoice-reader`.
3. **Shared Trust Statement with External Vendor**: Split `Service: lambda.amazonaws.com` and the external `AWS` partner account into **two separate Trust Statements** so adding `sts:ExternalId` (Confused Deputy protection) does not break AWS Lambda.
4. **Missing `/*` on S3 Object Action**: Updated `s3:GetObject` resource from `arn:aws:s3:::acme-billing-invoices` to `arn:aws:s3:::acme-billing-invoices/*`.

## 3-Check IAM PR Audit Checklist
- Lock exact Role & Compute ARNs — never allow `"Resource": "*"` on `iam:PassRole`.
- Keep **both** locks: `iam:PassedToService` on the caller policy AND `Principal` on the Role's Trust Policy (protects against silent config drift 6 months later).
- Always audit `iam:PassRole` alongside compute creation/execution permissions (`Lambda`, `EC2`, `ECS`).
