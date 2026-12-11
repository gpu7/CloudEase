# CloudEase
One-click static site deployment to AWS CloudFront — simple, fast, and AWS-native.

Deploy a local folder of static files to a private S3 bucket and a CloudFront distribution. The site is served on the default `*.cloudfront.net` certificate unless you pass `--domain`.

## Install

[pipx](https://pipx.pypa.io/) is the recommended way to install the `cloudease` command. CloudEase is not on PyPI. Install it from GitHub:

```bash
pipx install git+https://github.com/gpu7/CloudEase.git
cloudease --version
cloudease /path/to/folder
```

From a checkout of this repository:

```bash
pipx install .
pip install -e .
```

Either install also installs boto3. `python deploy.py` still runs the same commands without the `cloudease` command. The examples below use that form. If you run the file directly and have not installed this project, install boto3 first with `pip install boto3`.

## Usage

```bash
python deploy.py /path/to/folder
python deploy.py /path/to/folder --no-waf
python deploy.py /path/to/folder --domain example.com
python deploy.py /path/to/folder \
  --role-arn arn:aws:iam::123456789012:role/CloudEaseDeploy \
  --external-id your-external-id
python deploy.py --status /path/to/folder
python deploy.py --status /path/to/folder \
  --role-arn arn:aws:iam::123456789012:role/CloudEaseDeploy \
  --external-id your-external-id
python deploy.py --destroy --yes /path/to/folder
python deploy.py --destroy --yes /path/to/folder \
  --role-arn arn:aws:iam::123456789012:role/CloudEaseDeploy \
  --external-id your-external-id
python deploy.py --ui
```

## Local form

`python deploy.py --ui` serves a form at <http://127.0.0.1:8765>. Enter the site folder. Enable WAF starts checked; clear it to leave WAF off. Clearing it on a folder that already has a web ACL detaches that ACL. You can also set a domain, a role ARN, and an external ID. Leave the role ARN blank to use the same AWS credentials as the command line. The role ARN, external ID, and domain fields start empty. The folder must be inside your home directory. If a path is rejected, the page names the path you entered and the path it resolved to. The command-line deploy can still use a folder anywhere on disk. The page stays loading until the deploy finishes, then shows the CloudFront URL, the cost estimate, and the same output as the command. The form listens only on this machine and uses your AWS credentials. Do not forward the port. One deploy runs at a time in the form. A command-line deploy or destroy of that same folder fails while the form is working, and the page shows that message. If port 8765 is already in use, the command exits so you can stop the other form.

Register and log in from that page to keep roles and deploy history on this machine. Accounts are stored in `~/.cloudease/accounts.sqlite`. The directory is mode `0700` and the file is mode `0600`. Choose a username and a password of at least 8 characters. After you log in, save one or more role ARNs and external IDs, then pick a saved role on the deploy form. The account page lists each site's name, folder, CloudFront URL, last deploy time, and whether WAF is on. Redeploy runs that folder again with the role saved on that site. Destroy asks you to confirm, then removes that deployment. The bucket and distribution are reused until you destroy them. Those records belong to that username. Passwords are stored as scrypt hashes. Role ARNs and external IDs are stored in that file in plaintext, because redeploy has to read the external ID after a restart. Anyone who can read your home directory can read those IDs. Do not copy the file or commit it. The account page does not print a saved external ID in the role list. The command line does not use these accounts, and a saved role is not written into the site folder's `.cloudease.json`.

A login lasts 24 hours. Set `CLOUDEASE_SESSION_HOURS` to a whole number from 1 to 168 before starting the form to change that. When the time is up, the form asks you to log in again. Each form post includes a hidden token tied to that login. If the token is missing or stale, reload the page and submit again.

The $7/month plan is a Stripe subscription in test mode. A new account starts on a 7-day trial. Deploy and Redeploy need a trial or an active plan. Inactive disables those buttons on the form, and the server refuses those posts. Destroy stays available. Subscribe on the account page opens Stripe Checkout. Coming back from Checkout marks the plan active when the payment is paid. Manage billing opens the Stripe Customer Portal once a customer id is stored.

Use a test secret key. Live keys are refused and no request is sent. Before `python deploy.py --ui`:

```bash
export CLOUDEASE_STRIPE_SECRET_KEY=sk_test_...
```

The value must start with `sk_test_`. A key that starts with `sk_live_` or `rk_live_` is rejected. Optionally set `CLOUDEASE_STRIPE_PRICE_ID` to a test price id that starts with `price_`. Without it, Checkout uses a $7 monthly price named CloudEase. Pay with the test card `4242 4242 4242 4242`, any future expiry, and any CVC. Keep the form at <http://127.0.0.1:8765>. Checkout returns to that address. Leave `CLOUDEASE_STRIPE_LIVE` unset. The steps to turn live mode on are in the hosted control-plane section.

Coming back from Checkout updates the plan without a webhook. Cancel, renewal, and a failed payment need the Stripe CLI:

```bash
stripe listen --forward-to localhost:8765/stripe/webhook
```

Put the `whsec_` secret it prints in `CLOUDEASE_STRIPE_WEBHOOK_SECRET` and restart the form. Opening the account page also reads a stored subscription and updates the plan. In the Stripe test dashboard, turn on the customer portal once (Settings, Billing, Customer portal). Until you do, Manage billing shows Stripe's error on the account page.

`CLOUDEASE_PLAN_OVERRIDE=1` or `CLOUDEASE_PLAN_OVERRIDE=true` shows Trial, Active, and Inactive instead of Subscribe. That switch does not call Stripe and does not charge a card. The command line does not charge a card either.

`python deploy.py /path/to/folder`, `python deploy.py --status /path/to/folder`, and `python deploy.py --destroy --yes /path/to/folder` never read `accounts.sqlite` and never look at trial, active, or inactive. Anyone who can run the command on this machine can deploy while every account is inactive. That bypass is intentional.

The command prints the HTTPS URL when the distribution is deployed, then one cost line for a small site (10 GB transfer, 1 million requests, and 1 GB of S3 storage). The line starts with `Estimated monthly cost (estimate only, not a bill):`. The form shows that same sentence. When WAF is attached, the line also includes the web ACL, the managed rule group, and request inspection. The figure is an estimate, not a quote and not a bill. The first deploy usually takes several minutes. The distribution uses price class 100 (United States, Canada, and Europe). CloudFront charges apply until you delete it.

A deploy creates or reuses a WAFv2 web ACL in `us-east-1` and attaches it to the distribution. Pass `--no-waf`, or clear Enable WAF on the form, to leave it off. On a folder that already has an ACL, that detaches it from the distribution and does not delete it. The name and ARN stay in `.cloudease.json`, and the next deploy without `--no-waf` attaches that same ACL. `--destroy` deletes it. The ACL allows requests by default and includes the AWS managed rule group `AWSManagedRulesCommonRuleSet`. A web ACL costs about $5 per month, the rule group about $1 per month, and request inspection about $0.60 per million requests. Those monthly ACL and rule charges continue while the ACL exists, including after it is detached. Request inspection stops while it is detached. With WAF attached, the cost line includes those amounts for the assumed 1 million requests, about $6.62 in total. Without WAF, the line stays the CloudFront and S3 estimate of about $0.02 and does not include a detached ACL. When it is attached, the command prints `WAF attached: AWSManagedRulesCommonRuleSet`. `--waf` is still accepted and means the same as the default.

`--domain` requests or reuses an ACM certificate in `us-east-1` and, once it is issued, attaches that hostname as an alternate domain name. You must control DNS for the domain. CloudEase does not change DNS records for you, does not add `www` on its own, and does not call Route 53. Public ACM certificates are free and do not change the cost estimate. A run without `--domain` keeps the default `*.cloudfront.net` certificate and does not remove an alias that is already attached.

While the command waits, it prints `Add this DNS record now.` and the validation record on stderr. Add that record at your DNS provider and leave it in place so ACM can renew the certificate. The wait lasts up to 30 minutes. If it times out, add the record and run the same command again. The certificate ARN is stored in `.cloudease.json` and the request is not repeated. As soon as ACM returns the validation CNAME, it is stored there as `validation_name` and `validation_value`.

After a successful deploy that passed a domain, the first stdout line is still the `https://` CloudFront URL. The next lines are a copy-paste DNS checklist. It repeats the validation CNAME, using the name and value ACM returned, including a trailing dot, and then the site record. Use a CNAME to the CloudFront hostname, or an ALIAS or ANAME when the name is the zone apex. The local form shows the same checklist. If ACM does not return a validation CNAME, the checklist still prints the site record and says the validation CNAME was not returned. The site remains available at the `*.cloudfront.net` URL. A folder stays bound to the first domain you pass. Delete `.cloudease.json` before using a different name.

The site root URL serves `index.html`. CloudFront also returns that file, with status 200, when a path is missing. It maps both 404 and 403 to `/index.html`, because the private S3 origin answers a missing key with 403. A blocked WAF request is a 403 as well, so the browser receives `index.html` and the object is not read from S3. A second run of the same folder reuses the bucket and distribution, uploads the files again (up to 8 at a time), deletes objects that are no longer in the folder, and invalidates `/*`. An existing distribution picks up those error responses on the next deploy. The bucket itself is not deleted. Reuse state is stored in `.cloudease.json` inside that folder and is not uploaded. If the saved bucket or distribution is gone, delete `.cloudease.json` before deploying again.

HTML is uploaded with `Cache-Control: no-cache`. A file whose name contains a content hash of 8 or more hex digits, such as `app.a1b2c3d4.js`, is cached for one year and marked immutable. Other files are cached for one day. CloudFront may still keep HTML for one second at the edge. If a stale-object delete fails, the deploy stops before CloudFront changes. The error names the bucket, how many deletes failed, and the first key. Transient S3, CloudFront, WAF, and ACM errors are retried, up to 5 attempts, with backoff. Permanent errors still fail immediately. A second deploy or destroy of the same folder fails immediately. `.cloudease.lock` stays in the folder and is not uploaded. `--status` does not take that lock.

`python deploy.py --status /path/to/folder` prints the distribution status, the CloudFront domain, an alias when one is attached, the S3 bucket name saved in `.cloudease.json`, the ACM certificate status when a certificate ARN is saved, and whether a web ACL is attached. A missing certificate prints `certificate not found`. When the distribution has no web ACL but the saved ACL still exists, the line is `waf not attached (web ACL still exists and is billing)`. A detached web ACL keeps its monthly ACL and rule charges until `--destroy` deletes it. Status reads `.cloudease.json` and CloudFront. It calls ACM only when a certificate ARN is saved, and WAFv2 only when a detached ACL is saved. It does not call S3, upload files, change the distribution, or take the folder lock. Pass `--role-arn` when the distribution is in another account. It does not read `accounts.sqlite`.

## AWS credentials

CloudEase uses the standard boto3 credential chain.

```bash
aws configure
```

Or export keys for the current shell:

```bash
export AWS_ACCESS_KEY_ID=your-access-key
export AWS_SECRET_ACCESS_KEY=your-secret-key
export AWS_DEFAULT_REGION=us-east-1
```

The bucket is created in that region. If no region is set, the bucket is created in `us-east-1`.

The credentials need permission for:

- `sts:GetCallerIdentity`
- `s3:CreateBucket`, `s3:HeadBucket`, `s3:PutObject`, `s3:DeleteObject`, `s3:PutBucketPolicy`, `s3:PutPublicAccessBlock`, `s3:PutBucketTagging`
- `cloudfront:CreateOriginAccessControl`, `cloudfront:CreateDistribution`, `cloudfront:GetDistribution`, `cloudfront:GetDistributionConfig`, `cloudfront:UpdateDistribution`, `cloudfront:CreateInvalidation`, `cloudfront:GetInvalidation`, `cloudfront:TagResource`
- `wafv2:CreateWebACL`, `wafv2:GetWebACL`, and `wafv2:TagResource` unless you pass `--no-waf`. `CreateWebACL` is also allowed on `managedruleset/*/*` in this account, which is the resource IAM checks when the web ACL uses an AWS managed rule group. Deploy does not call `wafv2:ListWebACLs`.
- `acm:RequestCertificate`, `acm:AddTagsToCertificate`, `acm:DescribeCertificate`, `acm:ListCertificates` when you pass `--domain`

The bucket blocks public access. CloudFront reads it through an origin access control.

A new bucket, distribution, web ACL, and certificate are tagged `cloudease=true`. Requesting a certificate sends that tag, so the role also needs `acm:AddTagsToCertificate` on `*`. Origin access controls are not tagged. The distribution tag is a `cloudfront:TagResource` call after `CreateDistribution`. `CreateDistribution` accepts only `DistributionConfig`. Update and delete of a distribution, and certificate delete, require the tag `cloudease=true`. Create does not, because that tag is applied after create. Adding `s3:PutBucketTagging` or `cloudfront:TagResource` to this file does not change a role you already attached. That role needs the new action before the next new bucket or distribution can be tagged. Existing customer roles change only when that customer launches Connect AWS again.

## How a customer connects their AWS account

CloudEase publishes a site through an IAM role in the account that should own the bucket and the CloudFront distribution. Local mode uses a role named `CloudEaseDeploy`. Each hosted connect launch creates `CloudEaseDeploy-` plus 8 hex characters. Send the role ARN and the external id. Do not send access keys. Trust one deployer role ARN. Do not trust an account root.

### Local mode (recommended)

You run CloudEase on your own machine. This is the supported path.

Create `CloudEaseDeploy` in the account that will own the site. Set the trust principal to the IAM role your machine already uses, such as `arn:aws:iam::123456789012:role/YourDeployer`. That role calls `AssumeRole`. Pass `CloudEaseDeploy` as `--role-arn` and the external id as `--external-id`. The form fields are the same.

Leaving `--role-arn` off still uses your normal AWS credentials. A local deploy does not read `CLOUDEASE_DEPLOYER_ROLE_ARN`.

### Hosted mode

Customers who should not use a terminal use the [hosted control plane](#hosted-control-plane). That is code an operator deploys. This repository does not publish a live public URL. Local mode remains the supported path for someone running CloudEase on their own machine. A local deploy does not read `CLOUDEASE_DEPLOYER_ROLE_ARN`.

The external id is the same in both modes. Local destroy still needs the separate teardown policy below. The hosted connect stack includes those delete permissions. Updating these files does not change a role you already created.

In local mode, you call `AssumeRole` on your machine. In the hosted control plane, the operator role `CloudEaseDeployer` calls `AssumeRole`. The trust policy names one role either way.

Launch this stack while signed in to the account that will own the site. The template is [iam/cloudease-role.json](iam/cloudease-role.json).

[![Launch Stack](https://s3.amazonaws.com/cloudformation-examples/cloudformation-launch-stack.png)](https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/quickcreate?stackName=CloudEaseDeploy&templateURL=https%3A%2F%2Fraw.githubusercontent.com%2Fgpu7%2FCloudEase%2Fmain%2Fiam%2Fcloudease-role.json)

Enter the deployer role ARN. For local mode, that is the role you run CloudEase as. Acknowledge that the stack creates IAM resources, then create the stack. The role is named `CloudEaseDeploy`. The stack generates an external id and puts it on the trust policy. Open the stack outputs and copy `RoleArn` and `ExternalId` into `--role-arn` and `--external-id`, or into the form. The role itself is global. The stack is created in `us-east-1`.

From a checkout, you can upload `iam/cloudease-role.json` in CloudFormation instead of using the button. Create stack, choose Template is ready, and upload the file. Use the same parameter and copy the same outputs.

A new stack creates a new external id. Copy the outputs from that stack. Updating this file does not change a role you already created. If a role named `CloudEaseDeploy` is already in the account, the stack fails until that role is removed.

The role can create and update `cloudease-*` buckets, CloudFront distributions, origin access controls, `cloudease-*` web ACLs, and ACM certificates. It cannot delete them. Attach the optional policy in [Remove a deployment](#remove-a-deployment) when this role should run `--destroy`. The stack does not attach that policy.

There is no `iam:*` permission. Deploy never calls IAM. The only identity call is `sts:GetCallerIdentity`, which supplies the account id for the bucket policy. CloudFront, WAF, and ACM are limited to `us-east-1`, which is where those clients are created. S3 follows the customer's region.

`--role-arn` assumes that role and uses the temporary credentials for S3, CloudFront, WAF, and ACM. `--external-id` is the value in the trust policy. The caller must be allowed to assume the role. Without `--role-arn`, the command still uses `aws configure` or the environment keys in the section above.

### Create the role by hand

The policies are [iam/cloudease-trust.json](iam/cloudease-trust.json) and [iam/cloudease-deploy.json](iam/cloudease-deploy.json). They are templates. Replace the tokens before you create the role. `create-role` and `put-role-policy` reject the files until you do.

In the trust policy, replace `REPLACE_WITH_CLOUDEASE_DEPLOYER_ROLE_ARN` with the role ARN that may call `AssumeRole`. Use your own role for local mode. Do not use an account root ARN. Replace `REPLACE_WITH_CLOUDEASE_EXTERNAL_ID` with an external id you choose. The external id stops another caller who can see the role from using it. The CloudFormation stack generates one for you. Pick your own only for this manual role.

In the deploy policy, replace every `CUSTOMER_ACCOUNT_ID` with the 12-digit id of this account, the account where you create the role. That account owns the bucket and the distribution. Use the CloudEase account id there only when you are deploying inside the CloudEase account.

`distribution/*` and `origin-access-control/*` cover those resources in this account. CloudFront assigns the id when it creates the resource, so the role cannot name one distribution ahead of time. `cloudfront:CreateDistribution` and `cloudfront:CreateOriginAccessControl` stay on `*` because those actions have no resource ARN. `acm:RequestCertificate` and `acm:ListCertificates` stay on `*` for the same reason. Web ACLs stay limited to names that start with `cloudease-` in `us-east-1` global. Creating one also allows `wafv2:CreateWebACL` on `arn:aws:wafv2:us-east-1:<account>:global/managedruleset/*/*`. IAM authorizes that wildcard when the web ACL references an AWS managed rule group. `wafv2:TagResource` is on the same `cloudease-*` web ACL ARN, because create sends the `cloudease=true` tag. `wafv2:ListWebACLs` is omitted. That action has no resource ARN, and deploy does not list web ACLs.

Editing these files does not change a role you already attached. `--role-arn` and `--external-id` work the same way.

From the repo root:

```bash
aws iam create-role \
  --role-name CloudEaseDeploy \
  --assume-role-policy-document file://iam/cloudease-trust.json

aws iam put-role-policy \
  --role-name CloudEaseDeploy \
  --policy-name CloudEaseDeploy \
  --policy-document file://iam/cloudease-deploy.json
```

In the console: open IAM, choose Roles, then Create role. Choose Custom trust policy and paste the trust JSON. Choose Next, skip AWS managed policies, and name the role `CloudEaseDeploy`. After the role exists, add an inline policy named `CloudEaseDeploy` and paste the deploy JSON.

## Remove a deployment

```bash
python deploy.py --destroy --yes /path/to/folder
python deploy.py --destroy --yes /path/to/folder \
  --role-arn arn:aws:iam::123456789012:role/CloudEaseDeploy \
  --external-id your-external-id
```

`--destroy` does nothing until you also pass `--yes`. It then reads `.cloudease.json` in that folder and deletes the resources it names. It disables the CloudFront distribution, waits until the status is Deployed, and then deletes the distribution. It also deletes the web ACL, the origin access control, and the S3 bucket and its objects, including older versions and delete markers. It refuses to delete a bucket whose name does not start with `cloudease-`. If an object delete reports an error, the bucket and `.cloudease.json` stay. The wait can take as long as a deploy. When every step succeeds, the command deletes `.cloudease.json`. Files in the folder, such as `index.html`, stay on disk. DNS records are left in place.

This cannot be undone. The site stops serving when the distribution is disabled. A certificate is deleted only when CloudEase requested it. A certificate that was already in the account, or that was saved before this check, is left in place and the command says so. If the command stops partway, run it again. Resources that are already gone are skipped, and `.cloudease.json` stays until every step succeeds.

The deploy policy cannot delete these resources. To run `--destroy` with `--role-arn`, attach [iam/cloudease-teardown.json](iam/cloudease-teardown.json) as a second inline policy named `CloudEaseTeardown`. Replace `CUSTOMER_ACCOUNT_ID` in that file with the same account id you used in the deploy policy. Keep it separate. Do not paste it into the deploy policy.

```bash
aws iam put-role-policy \
  --role-name CloudEaseDeploy \
  --policy-name CloudEaseTeardown \
  --policy-document file://iam/cloudease-teardown.json
```

Without that policy, use credentials that can delete the bucket, distribution, origin access control, web ACL, and certificate. A logged-in user can press Destroy on the account page. That shows a confirmation page before anything is deleted. The confirmed post uses the role saved on the site. An inactive plan can still destroy. The command line does not check the plan.

## Hosted control plane

This is the customer path: sign up, connect an AWS account, upload a folder or paste a Git URL, and deploy. The site list can redeploy or destroy. Resources stay in the customer's AWS account. Local mode remains the supported path for someone running CloudEase on their own machine.

The website is a Cloudflare Worker that proxies every request to a container. The container runs `python controlplane.py`. That process imports the same deploy, account, and Stripe code as the local form. The Worker does not log in, bill, or call AWS. Python Workers cannot run a deploy: they have no `fcntl`, and a CloudFront wait can take minutes.

`python deploy.py` and `python deploy.py --ui` are unchanged. They do not call the control plane and they do not read `CLOUDEASE_DEPLOYER_ROLE_ARN`.

### Operator setup

The hosted process assumes a role named `CloudEaseDeployer` in the operator account, then assumes the customer's connect role. Each Connect AWS launch names that role `CloudEaseDeploy-` plus 8 hex characters. Do not use an account root. Do not put a customer's access keys on the control plane. `python deploy.py` and `python deploy.py --ui` do not read `CLOUDEASE_DEPLOYER_ROLE_ARN` and do not assume this role.

The Worker allows outbound internet and does not intercept HTTPS, so the container can call `https://sts.us-east-1.amazonaws.com`. The caller check and AssumeRole retry a connection failure four times, waiting 1, 2, and 4 seconds. `npx wrangler tail` logs the exception type and, in parentheses, the DNS or socket cause. A remaining `EndpointConnectionError` means the container still cannot open that connection. A new IAM policy does not fix it.

From a checkout, with AWS credentials that can create an IAM role and a bucket:

```bash
controlplane/provision-aws.sh
```

The script creates or updates `CloudEaseDeployer`, an IAM user named `cloudease-control-plane` that is the only principal allowed to assume it, and a private bucket named `cloudease-control-` plus the account id. It uploads [iam/cloudease-connect.json](iam/cloudease-connect.json) to `templates/cloudease-connect.json` in that bucket. The role may assume `arn:aws:iam::*:role/CloudEaseDeploy` and `arn:aws:iam::*:role/CloudEaseDeploy-*` only when the caller passes an external id. The access key is written to `~/.cloudease/control-plane.env` with mode `0600`. The script does not print the secret. Do not commit that file. This repository does not contain the operator account id. If that user already has an access key and the file is missing, the script stops. AWS cannot show the secret again.

The container disk is wiped when the instance stops. With `CLOUDEASE_STATE_BUCKET` set, the process copies `control.sqlite` and the site files to that bucket and restores them on startup. Leave the variable unset and the files stay only on the local disk.

Set these on the container. The Cloudflare script below uploads the ones stored in the env file.

- `CLOUDEASE_DEPLOYER_ROLE_ARN`, the operator role ARN
- `CLOUDEASE_CONTROL_PLANE_URL`, the public `https` origin of this app, with no path
- `CLOUDEASE_STATE_BUCKET`, the private bucket from the script. Connect AWS signs `templates/cloudease-connect.json` in this bucket
- `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` for `cloudease-control-plane`. The process uses them to assume `CloudEaseDeployer`. If the process is already that role, it does not assume it again
- `CLOUDEASE_STRIPE_SECRET_KEY`, a Stripe test secret (`sk_test_...`). Live keys are refused before any request while `CLOUDEASE_STRIPE_LIVE` is unset. The price is $7/month in test mode, same as the local form. Optional: `CLOUDEASE_STRIPE_PRICE_ID` and `CLOUDEASE_STRIPE_WEBHOOK_SECRET`
- `PORT`, set to `8080` by the container image. When `PORT` is set, the app listens on `0.0.0.0`. Without it, `python controlplane.py` listens on `127.0.0.1:8766`
- `CLOUDEASE_BOT_TOKEN` and `CLOUDEASE_BOT_USER`. Both are required for a Grok bot. A missing or short token, or a missing username, returns an error that names the setting. See below.

In the image, `CLOUDEASE_CONTROL_DB` is `/var/lib/cloudease/control.sqlite`. A process started without that variable still uses `~/.cloudease/control.sqlite`.

`CLOUDEASE_PLAN_OVERRIDE` works the same way as the local form. Leave it unset for customers.

Trial and active plans can deploy. An inactive plan cannot. Destroy stays available. A new account can deploy during the trial without Stripe keys.

### Deploy the control plane

Cloudflare Containers need the Workers Paid plan. Create an API token that can edit Workers scripts and Containers, and export it as `CLOUDFLARE_API_TOKEN`. Running `npx wrangler login` once from `controlplane/` is the other way.

```bash
controlplane/configure-cloudflare.sh
```

The script installs the Worker dependencies, runs `npx wrangler deploy` from `controlplane/`, and uploads the AWS key, the deployer role ARN, the state bucket, and the `*.workers.dev` origin as Worker secrets. It does not print the access key. The `*.workers.dev` name needs no DNS record.

Hosted pages send a Content Security Policy. `form-action` includes `'self'` so login, register, and the other same-origin forms can post. It also includes `https://cloudease.us` because those posts redirect there, and `https://checkout.stripe.com` for Subscribe. Chrome and Safari check that redirect and report the form URL.

The image builds from the repository root because it needs `deploy.py` and the IAM templates. You can build it by hand with:

```bash
docker build -f controlplane/Dockerfile .
```

To use your own hostname, add the DNS record at your DNS host, attach that route to the Worker, and set `CLOUDEASE_CONTROL_PLANE_URL` to that `https` origin with `npx wrangler secret put` from `controlplane/`. For Stripe, put `CLOUDEASE_STRIPE_SECRET_KEY` the same way. Point the webhook at `https://<host>/stripe/webhook`. In the Stripe test dashboard, turn on the customer portal once (Settings, Billing, Customer portal).

Live Stripe stays off. Do not set `CLOUDEASE_STRIPE_LIVE` until the live keys are ready. While that flag is unset, a key that starts with `sk_live_` or `rk_live_` is refused. When the keys are ready:

1. In the live Stripe dashboard, create a $7/month price named CloudEase and copy its `price_...` id.
2. Add a live webhook endpoint at `https://cloudease-control-plane.cloudease.workers.dev/stripe/webhook` for `checkout.session.completed`, `customer.subscription.updated`, and `customer.subscription.deleted`. Copy the `whsec_...` signing secret.
3. Turn on the customer portal once (Settings, Billing, Customer portal) in the live dashboard.
4. From `controlplane/`, upload the secrets and do not print them. The secret key must be `sk_live_...` or `rk_live_...`. The price id must be `price_...`. Set `CLOUDEASE_STRIPE_LIVE` to `1`. A test key is rejected in live mode, and live mode does not invent an inline price.

```bash
npx wrangler secret put CLOUDEASE_STRIPE_SECRET_KEY
npx wrangler secret put CLOUDEASE_STRIPE_PRICE_ID
npx wrangler secret put CLOUDEASE_STRIPE_WEBHOOK_SECRET
npx wrangler secret put CLOUDEASE_STRIPE_LIVE
```

5. Redeploy so the container receives the flag: `npx wrangler deploy` from `controlplane/`. A secret change is not enough on its own, because the container keeps the environment from the last start and this flag is new.

The Connect AWS button loads [iam/cloudease-connect.json](iam/cloudease-connect.json) from the private state bucket at `templates/cloudease-connect.json`. Each page load signs a 7-day GET for `https://s3.us-east-1.amazonaws.com/<bucket>/templates/cloudease-connect.json` and puts that URL in the CloudFormation quick-create link. The bucket stays private. If the bucket is unset or the URL cannot be signed, the button stays off and the page says the template is not published. Uploading a new copy of the template updates the file the next signed URL fetches. A template-only upload does not need `npx wrangler deploy`. The container builds the quick-create link, including the role name, so a change to that link needs `npx wrangler deploy` from `controlplane/`.

A connection that already finished keeps the role from that stack. Updating the template does not add `s3:GetObject` to that role, so HeadObject on an existing site keeps returning 403 until you create a new connection. The same limit applies to destroy: an existing role lacks `s3:ListBucketVersions`, `s3:ListBucketMultipartUploads`, and `s3:DeleteObjectVersion`, so `ListObjectVersions` keeps returning 403 until that new connection exists. A finished connection also lacks `acm:AddTagsToCertificate` until that new stack is created, so a custom domain request fails until you connect again. On the dashboard, Disconnect AWS forgets the saved role and external id for that login. Sites and AWS resources stay. Connect AWS appears again. CloudFormation creates a new stack and a new `CloudEaseDeploy-` role, and the callback saves that role. The control plane uses the newest finished connection. The previous stack stays in the account until you delete it.

The stack must be launched in the account that will own the bucket and the distribution. Each launch uses a new stack name and role name, `CloudEaseDeploy-` plus 8 hex characters, passed as `stackName` and `param_RoleName`. An existing role named `CloudEaseDeploy` does not block that stack. The customer does not copy a role ARN or an external id. The stack posts them back to `/connect/callback`. With `CLOUDEASE_PUBLIC_URL` and `CLOUDEASE_CONTROL_PLANE_URL` both unset, that callback is `https://cloudease-control-plane.cloudease.workers.dev/connect/callback`. The page then shows only the 12-digit account id.

The deploy form has an unchecked Basic firewall (WAF) box. Leave it off and the small-site estimate is about $0.02 a month. Check it and the estimate is about $6.62 a month. The page updates that figure before you deploy. The server turns the firewall on only when the form sends `waf=yes`. The redeploy form starts checked when that site already has a web ACL. The bot still deploys with the firewall on. The deploy form and each site's redeploy form have an optional domain. The hint under that field is `Optional, e.g. www.example.com. The DNS record appears on the deploy page as soon as it is ready. Add it while the deploy runs.` CloudEase requests a DNS-validated certificate in us-east-1, shows that record in a copy-paste box on the job page and on the site row while validation is pending, and attaches the name after the certificate is issued. Leave that CNAME in place so the certificate can renew, and point the domain at the `cloudfront.net` hostname. A blank domain keeps the default `*.cloudfront.net` certificate. Upload a folder of static files, such as index.html, CSS, JavaScript, and images, or a .zip of that folder. If you also paste a Git URL, the folder is deployed. Git URLs must be `https` on `github.com` or `gitlab.com`.

Destroy asks you to type the site name. That removes the CloudFront distribution, the S3 bucket, the WAF, the certificate, and the saved upload copy. It cannot be undone. A running destroy job is labeled Destroying…. A running deploy stays Deploying.

Redeploy of an uploaded site publishes the saved copy again. Choose a folder on that site's Redeploy form to replace the saved files first. The saved bucket and distribution stay. A Git site updates with `git pull` and ignores an attached folder.

A hosted deploy writes one progress line per step. Each line starts with a UTC timestamp, for example `2026-12-06T19:53:08Z waiting for distribution status`. An upload line names the local file and the S3 key, then the object ETag and whether that ETag changed. A reused distribution logs `creating invalidation /*`. The lines do not include a role ARN, an external ID, or an access key. The dashboard shows Connected, Deployed, Deploying, Destroying…, and Error. The plan line reads like `Your trial: 6 days left. Subscribe to keep deploying.` While Stripe is not in live mode, a Test mode badge sits beside Subscribe or Manage billing. Each deployed site also shows the same small-site monthly estimate as the command line, about $0.02 without WAF and about $6.62 with WAF, and that figure is not a bill. A running job shows a spinner and refreshes the log every few seconds. A finished job stays on that page. The Sites link goes back to the dashboard. An error stays on the job page. The job page still records the status as running, done, or error. From `controlplane/`, `npx wrangler tail` shows the same lines. A change to this logging needs `npx wrangler deploy` from `controlplane/`.

### Grok bot

A bot calls the control plane over HTTPS. It does not use the browser cookie. Both `CLOUDEASE_BOT_TOKEN` and `CLOUDEASE_BOT_USER` are required. The token must be at least 16 characters. If either secret is missing, or the token is shorter than that, the response names the setting to set. The username does not have to be registered first. The control plane creates a trial account for it, and every call acts as that account. An existing account with the same name is reused. The request cannot choose a different account.

Create a token, then store both values from `controlplane/`. The token is a secret. Do not put it in a query string, a JSON body, or a log. Send it only as `Authorization: Bearer $TOKEN`.

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
npx wrangler secret put CLOUDEASE_BOT_TOKEN
npx wrangler secret put CLOUDEASE_BOT_USER
npx wrangler deploy
```

`CLOUDEASE_BOT_USER` is the account name, not a password. It does not need to exist yet. The container sees a new secret after that deploy. An old container can keep serving for up to 10 minutes. If it still returns `The bot user is not available`, the next `/bot` call replaces that container, and the new process creates the account.

Status is the saved site, not a live AWS read. A site response has the id, name, url, domain, whether it is deployed, and the same short monthly estimate as the dashboard. It does not include a certificate ARN or a server path.

```bash
ORIGIN=https://cloudease-control-plane.cloudease.workers.dev
curl -sS -H "Authorization: Bearer $TOKEN" "$ORIGIN/bot/sites"
curl -sS -H "Authorization: Bearer $TOKEN" "$ORIGIN/bot/sites/1"
curl -sS -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"docs","git":"https://github.com/org/repo"}' \
  "$ORIGIN/bot/deploy"
curl -sS -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"site_id":1}' \
  "$ORIGIN/bot/redeploy"
curl -sS -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"site_id":1,"confirm":"destroy"}' \
  "$ORIGIN/bot/destroy"
curl -sS -H "Authorization: Bearer $TOKEN" "$ORIGIN/bot/jobs/JOB"
```

Deploy, redeploy, and destroy return HTTP 202 with `job_id` and the current `status`. Poll the job until that status is `done` or `error`. The job body includes the url, the message, and the redacted log lines. Destroy runs only when `confirm` is the exact string `destroy`. An inactive plan can destroy. It cannot deploy or redeploy. A Git deploy uses an `https` GitHub or GitLab URL. Redeploy of a Git site pulls. Redeploy of an upload publishes the saved copy again.

The default `pytest` run does not need Cloudflare, AWS, Stripe, or git credentials.

## Marketing site

The public pages live in `site/`. They are static HTML and CSS, plus `site/form.js` and a Pages Function at `site/functions/api/contact.js`. There is no build step. Cloudflare Pages project `cloudease` serves that directory at <https://cloudease.us>. Privacy is at `/privacy` and terms are at `/terms`. Every page links to them, and to Contact, in the footer. Unknown paths use `site/404.html`.

`www.cloudease.us` answers through Cloudflare and currently returns HTTP 522. The hostname is proxied, and it is not a CNAME to `cloudease-4gs.pages.dev`, so a Pages Function never runs. Two dashboard steps clear that. This repository does not apply either one.

1. In the `cloudease.us` zone, open Rules, then Redirect Rules, then Create rule. Match hostname `www.cloudease.us`. Dynamic redirect to `concat("https://cloudease.us", http.request.uri.path)`, preserve the query string, status 301. That rule runs at the edge and does not need the origin.
2. On the Pages project `cloudease`, open Custom domains and add `www.cloudease.us`. Once Pages serves the hostname, the Function 301s `www` to `https://cloudease.us` and keeps the path and query. A CNAME from `www` to `cloudease-4gs.pages.dev` is the DNS record that reaches Pages.

The support form posts to `/api/contact`. That Pages Function checks the honeypot, Cloudflare Turnstile, and the fields, then calls the private Worker `cloudease-mail`. The Worker sends through Cloudflare Email Routing from `contact@cloudease.us` and only to `richardcaseyhpc@protonmail.com`. Pages cannot hold a `send_email` binding, so the `EMAIL` binding lives in `mail/wrangler.jsonc`. The Worker source is outside `site/` so a Pages upload does not publish it. The Turnstile secret is the Pages secret `TURNSTILE_SECRET`. Do not commit it.

From `mail/`, after `npx wrangler login` once:

```bash
npx --yes wrangler@4.86.0 deploy
```

Then from `site/`. Wrangler 4.86 reads `wrangler.jsonc` and `functions/` from the current directory, and it rejects `--config` for Pages:

```bash
npx --yes wrangler@4.86.0 pages deploy . --project-name cloudease
```

Deploy the Worker before Pages. A push to GitHub does not deploy either one.

## Releases

The version is `project.version` in `pyproject.toml`. `cloudease --version` prints that value. To publish a release, commit the version, tag `vX.Y.Z` so the tag matches it, and push the tag. Then create the GitHub release:

```bash
git tag v0.1.0
git push origin v0.1.0
gh release create v0.1.0 --repo gpu7/CloudEase --title "v0.1.0" --generate-notes
```

Do not tag a commit whose `project.version` does not match the tag.

## CI

Pushes and pull requests to `main` run on Python 3.12 with [uv](https://docs.astral.sh/uv/): `ruff check`, `ruff format --check`, and `pytest`. That default test run does not install moto and does not need AWS credentials.

Dependabot checks the control-plane npm packages in `controlplane/package.json`.

```bash
uv sync --python 3.12 --dev
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

An opt-in test runs the core deploy, redeploy, and destroy flow against [moto](https://docs.getmoto.org/), a local AWS mock. It does not call live AWS. Set `CLOUDEASE_MOTO=1` or the file stays skipped:

```bash
uv sync --group moto
CLOUDEASE_MOTO=1 uv run --group moto pytest tests/test_moto_deploy.py
```

The same Ruff checks are in `.pre-commit-config.yaml`. Security reports go to the contact in [SECURITY.md](SECURITY.md). Do not open a public issue.

## Draft terms and privacy

[TERMS.md](TERMS.md) and [PRIVACY.md](PRIVACY.md) are drafts for this prototype. They are not legal advice and they are not policies for a launched service.
