# Security policy

Clavis holds the secrets other tools are not allowed to see, so a flaw in it matters more than in most
software. Reports are welcome and taken seriously.

## Reporting a vulnerability

Do not open a public issue for anything you believe is exploitable.

- Use GitHub's private reporting: **Security → Report a vulnerability** on this repository.
- Or email goras.francesco@protonmail.com, encrypted with the PGP key at
  https://francescogorini.com/keys.txt if the details should not travel in the clear.

Include the version (`clavisd serve` logs it at startup), the platform, what you did, what happened and what
you expected. A proof of concept helps, a fix helps more.

You will get an acknowledgement within a few days, and a fix or an honest assessment within 30 days for a
confirmed issue. Credit goes in the release notes unless you prefer otherwise.

## Scope

In scope: anything that lets a request from the sandbox obtain a secret it was not approved for, send a
secret to a host it is not bound to, bypass or spoof the approval dialog, read secrets from the database
without a slot, tamper with the audit log undetected, or recover a secret from a binary, a crash or a log.

Out of scope, by design: a compromised host. The threat model in the README is that the host is trusted and
the sandbox is not. While a session grant is active the sandbox may make any request to the bound host; that
is a documented property, not a bug.

## Supported versions

The latest release only. Fixes go into a new release; nothing is backported.

## Verifying what you run

Release binaries are reproducible and their checksums are PGP-signed. The README has the three commands.
