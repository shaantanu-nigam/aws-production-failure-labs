# AWS Production Failure Labs

Small, hands-on before-and-after AWS policy audits and zero-cost local simulators accompanying my YouTube notes ([@shantanu_nigam](https://www.youtube.com/@shantanu_nigam)).

| Lab | Topic | Local Simulator | Walkthrough |
| :---: | :--- | :---: | :--- |
| **01** | [`01-iam-passrole`](./01-iam-passrole) — Wildcard `iam:PassRole` privilege escalation & 2-lock fix | JSON diff | [Watch on YouTube](https://www.youtube.com/watch?v=NFe3lCTgqsw) |
| **02** | [`02-s3-kms-403-traps`](./02-s3-kms-403-traps) — Why S3 `ListBucket` returns `200 OK` while `GetObject` fails `403` (HTTPS `Deny` + cross-account KMS dual-lock) | `node verify-audit.mjs` (`1/5 → 5/5`) | [Watch on YouTube](https://www.youtube.com/watch?v=LfSSftS95h8) |

---

Built while studying AWS Solutions Architect Associate (`SAA-C03`) and production cloud security in public.
- **YouTube:** [@shantanu_nigam](https://www.youtube.com/@shantanu_nigam)
- **LinkedIn:** [shantanu-nigam](https://www.linkedin.com/in/shantanu-nigam/)
