# Terms of use

**Draft.** This file is a draft for the CloudEase prototype. It is not legal advice and it is not a contract for a launched service.

CloudEase is a local tool that deploys a folder of static files to an AWS account you choose. The software is licensed under the MIT License in `LICENSE`. That license's warranty disclaimer applies. The authors provide the prototype as it is.

The cost line that begins `Estimated monthly cost (estimate only, not a bill):` is an estimate for a small assumed site. It is not a quote and not a bill. You pay AWS for the resources CloudEase creates in your account. A web ACL keeps its monthly charges while it exists, including after it is detached from the distribution. Public ACM certificates do not add a separate certificate fee.

You are responsible for the AWS credentials you use, the files you upload, and any domain name you attach. Attach a domain only when you control its DNS.

`python deploy.py --ui` listens on `127.0.0.1` only. Do not forward that port or expose the form to a network.

Stripe support in this prototype is test mode. A secret key that starts with `sk_live_` or `rk_live_` is refused, and no request is sent. A test-mode subscription is not a charge by CloudEase. Card handling, if you use Stripe, is between you and Stripe.

The hosted control plane in this repository is code an operator can deploy. This repository does not operate that service and does not publish a public URL for it. Running the program on your computer does not create an account with the authors.
