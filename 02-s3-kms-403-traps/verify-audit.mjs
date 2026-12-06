import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const targetPath =
  process.argv[2] ?? path.resolve(__dirname, 'buggy-s3-kms-audit.json');

const BUCKET_ARN = 'arn:aws:s3:::acme-prod-invoices';
const OBJECT_ARN = 'arn:aws:s3:::acme-prod-invoices/2026/inv-1042.pdf';
const ROLE_ARN = 'arn:aws:iam::222222222222:role/AnalyticsWorkerRole';
const EXPECTED_CMK_ARN = 'arn:aws:kms:ap-south-1:111111111111:key/cmk-invoices-prod';

const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const CYAN = '\x1b[36m';
const BOLD = '\x1b[1m';
const RESET = '\x1b[0m';

function toArray(val) {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

function matchPattern(pattern, target) {
  if (pattern === '*') return true;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(target);
}

function matchesPrincipal(stmtPrincipal, callerArn) {
  if (stmtPrincipal === '*') return true;
  if (typeof stmtPrincipal === 'object' && stmtPrincipal !== null) {
    const awsPrincipals = toArray(stmtPrincipal.AWS);
    return awsPrincipals.some(
      (p) => p === '*' || p === callerArn || (callerArn.startsWith('arn:aws:iam::222222222222:') && p === 'arn:aws:iam::222222222222:root')
    );
  }
  return false;
}

function matchesCondition(condition, ctx) {
  if (!condition) return true;
  if (condition.Bool && condition.Bool['aws:SecureTransport'] !== undefined) {
    const expected = String(condition.Bool['aws:SecureTransport']).toLowerCase();
    const actual = String(ctx.secureTransport).toLowerCase();
    if (expected !== actual) return false;
  }
  return true;
}

function evaluatePolicy(policy, req, requirePrincipal = false) {
  let allowed = false;
  let denied = false;
  for (const stmt of toArray(policy?.Statement)) {
    if (requirePrincipal && !matchesPrincipal(stmt.Principal, req.principal)) continue;
    const actionHit = toArray(stmt.Action).some((a) => matchPattern(a, req.action));
    const resourceHit = toArray(stmt.Resource).some((r) => matchPattern(r, req.resource));
    const condHit = matchesCondition(stmt.Condition, req);
    if (actionHit && resourceHit && condHit) {
      if (stmt.Effect === 'Deny') denied = true;
      if (stmt.Effect === 'Allow') allowed = true;
    }
  }
  return { allowed, denied };
}

const raw = fs.readFileSync(targetPath, 'utf8');
const doc = JSON.parse(raw);

console.log(`\n${BOLD}${CYAN}=== AWS S3 + Cross-Account KMS Policy Audit Simulator ===${RESET}`);
console.log(`Target: ${path.basename(targetPath)}\n`);

const results = [];
function record(name, pass, detail) {
  results.push({ name, pass, detail });
  const badge = pass ? `${GREEN}${BOLD}[200 OK · PASS]${RESET}` : `${RED}${BOLD}[403 AccessDenied · FAIL]${RESET}`;
  console.log(`${badge} ${BOLD}${name}${RESET}`);
  console.log(`   -> ${detail}\n`);
}

// Check 1: ListBucket over HTTPS (Cross-account requires BOTH Bucket Policy + Role Policy)
{
  const req = { principal: ROLE_ARN, action: 's3:ListBucket', resource: BUCKET_ARN, secureTransport: true };
  const bp = evaluatePolicy(doc.AccountA_BucketPolicy, req, true);
  const rp = evaluatePolicy(doc.AccountB_AnalyticsRolePolicy, req, false);
  const ok = !bp.denied && !rp.denied && bp.allowed && rp.allowed;
  record(
    '1. s3:ListBucket on arn:aws:s3:::acme-prod-invoices (HTTPS)',
    ok,
    ok
      ? 'Both Account A Bucket Policy and Account B Role Policy allow ListBucket on the bucket ARN.'
      : `Denied or missing Allow on bucket ARN (${BUCKET_ARN}).`
  );
}

// Check 2: GetObject over HTTPS (Tests arn:::bucket vs arn:::bucket/* bug!)
{
  const req = { principal: ROLE_ARN, action: 's3:GetObject', resource: OBJECT_ARN, secureTransport: true };
  const bp = evaluatePolicy(doc.AccountA_BucketPolicy, req, true);
  const rp = evaluatePolicy(doc.AccountB_AnalyticsRolePolicy, req, false);
  const ok = !bp.denied && !rp.denied && bp.allowed && rp.allowed;
  record(
    '2. s3:GetObject on arn:aws:s3:::acme-prod-invoices/* (HTTPS)',
    ok,
    ok
      ? 'Both Bucket Policy and Role Policy cover object ARN (/*).'
      : !bp.allowed
      ? `TRAP #1: AccountA_BucketPolicy forgot "${BUCKET_ARN}/*"! ListBucket worked, but GetObject failed 403.`
      : 'AccountB_AnalyticsRolePolicy does not allow s3:GetObject on object ARN (/*).'
  );
}

// Check 3: Plain HTTP Request MUST be Explicitly Denied (AND zero accidental Allow *!)
{
  const httpReq = { principal: ROLE_ARN, action: 's3:GetObject', resource: OBJECT_ARN, secureTransport: false };
  const bpHttp = evaluatePolicy(doc.AccountA_BucketPolicy, httpReq, true);
  const anonHttpsReq = {
    principal: 'arn:aws:iam::999999999999:user/random-stranger',
    action: 's3:ListBucket',
    resource: BUCKET_ARN,
    secureTransport: true,
  };
  const anonObjReq = {
    principal: 'arn:aws:iam::999999999999:user/random-stranger',
    action: 's3:GetObject',
    resource: OBJECT_ARN,
    secureTransport: true,
  };
  const bpAnonBucket = evaluatePolicy(doc.AccountA_BucketPolicy, anonHttpsReq, true);
  const bpAnonObj = evaluatePolicy(doc.AccountA_BucketPolicy, anonObjReq, true);
  const anonAllowed = bpAnonBucket.allowed || bpAnonObj.allowed;

  const ok = bpHttp.denied && !anonAllowed;
  record(
    '3. Force HTTPS Only (Explicit Deny on aws:SecureTransport=false & NO Allow *)',
    ok,
    ok
      ? 'Plain HTTP is Explicitly Denied and random strangers are NOT allowed over HTTPS.'
      : anonAllowed
      ? 'TRAP #2: Bucket Policy has "Effect": "Allow" with "Principal": "*" — accidentally allows strangers over HTTPS instead of Denying insecure HTTP!'
      : 'TRAP #2: Plain HTTP request was NOT explicitly denied! Use Effect: "Deny" with aws:SecureTransport: "false".'
  );
}

// Check 4: Customer Managed Key (CMK) instead of AWS-managed alias/aws/s3
{
  const keyId = doc.BucketEncryptionConfig?.kmsKeyId ?? '';
  const isCmk = keyId === EXPECTED_CMK_ARN;
  record(
    '4. Bucket Encryption Uses Customer Managed Key (CMK), NOT alias/aws/s3',
    isCmk,
    isCmk
      ? `Using editable CMK (${EXPECTED_CMK_ARN}) with S3 Bucket Key enabled.`
      : `TRAP #3: Bucket uses "${keyId}". You CANNOT edit alias/aws/s3 Key Policy for cross-account access — switch to "${EXPECTED_CMK_ARN}"!`
  );
}

// Check 5: Cross-Account KMS Dual-Side Permission (Account A Key Policy + Account B IAM Role Policy)
{
  const kmsReq = {
    principal: ROLE_ARN,
    action: 'kms:Decrypt',
    resource: EXPECTED_CMK_ARN,
    secureTransport: true,
  };
  const kp = evaluatePolicy(doc.AccountA_KmsKeyPolicy, kmsReq, true);
  const rp = evaluatePolicy(doc.AccountB_AnalyticsRolePolicy, kmsReq, false);
  const ok = !kp.denied && !rp.denied && kp.allowed && rp.allowed;
  record(
    '5. Cross-Account kms:Decrypt Allowed on BOTH Sides (Key Policy + IAM Role)',
    ok,
    ok
      ? 'Both Account A KMS Key Policy and Account B IAM Role Policy allow kms:Decrypt!'
      : !kp.allowed && !rp.allowed
      ? 'TRAP #4: Missing kms:Decrypt in BOTH AccountA_KmsKeyPolicy AND AccountB_AnalyticsRolePolicy!'
      : !kp.allowed
      ? 'TRAP #4: AccountB_AnalyticsRolePolicy allows kms:Decrypt, but AccountA_KmsKeyPolicy still blocks Account B!'
      : 'TRAP #4: AccountA_KmsKeyPolicy trusts Account B, but AccountB_AnalyticsRolePolicy forgot kms:Decrypt!'
  );
}

const passed = results.filter((r) => r.pass).length;
const summaryColor = passed === results.length ? GREEN : YELLOW;
console.log(`${BOLD}${summaryColor}Result: ${passed}/${results.length} checks passed.${RESET}\n`);
process.exit(passed === results.length ? 0 : 1);
