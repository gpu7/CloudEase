# Privacy

**Draft.** This file is a draft for the CloudEase prototype. It is not legal advice and it is not a privacy policy for a launched service.

CloudEase runs on your computer. It does not send your site files or AWS credentials to a server operated by the authors.

Your site files stay on disk until you deploy them. A deploy uploads those files to an S3 bucket in the AWS account your credentials select. AWS then stores and serves them under that account. CloudEase does not keep a copy of the deployed files.

AWS credentials are read from the standard boto3 sources on your machine, such as environment variables or the AWS config file. The local form can also assume a role ARN you enter. Those secrets stay in your environment and in requests to AWS. They are not written to `.cloudease.json`.

The local account file `accounts.sqlite` stays on your computer. It stores a username, a password hash, session records, saved role ARNs and external IDs, and, when you use billing, the Stripe customer id and subscription id. The form listens on `127.0.0.1` only.

If an operator runs the hosted control plane, that process stores the same kind of account data, plus the customer role ARN, external id, and site folder, in `CLOUDEASE_CONTROL_DB` on the operator's disk. This repository does not run that service.

If you set a Stripe test secret key, Checkout, the customer portal, and the webhook talk to Stripe. Stripe's own privacy policy covers what Stripe receives. CloudEase stores the customer id and subscription id that Stripe returns. Live Stripe keys are refused before any request.

This prototype does not include analytics or third-party trackers.

`python deploy.py --destroy` deletes the AWS resources named in that folder's `.cloudease.json`. It does not delete `accounts.sqlite` or other local account data.
