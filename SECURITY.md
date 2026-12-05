# Security Policy

CloudEase is a small Python CLI for deploying static sites to AWS CloudFront.

CodeQL scans Python and GitHub Actions on `main` and on pull requests. Dependabot opens weekly update pull requests for pip and GitHub Actions.

## Reporting a vulnerability

**Do not report security vulnerabilities through public GitHub issues.**

Email **richardcaseyhpc@protonmail.com** and include:

- A description of the vulnerability
- Steps to reproduce
- Potential impact
- The version or commit, if you know it

We will acknowledge receipt within 48 hours and aim to send a fuller response within 7 business days. Please give us time to fix the issue before any public disclosure.

## Practices

- Never commit `.env` files, AWS credentials, private keys, or other secrets
- Configure cloud credentials outside the repository
- Review dependency update pull requests before merging
