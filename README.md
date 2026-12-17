# DMARC and SPF check (GitHub Action)

Fail a GitHub workflow when a domain's email authentication breaks: a deleted DMARC record, an SPF record over the 10-lookup limit, a weakened DMARC policy, a second SPF record someone added by mistake.

Run it on a schedule to watch your domains, or on pull requests in the repository that holds your DNS records.

- **Read-only.** DNS queries plus one HTTPS request for the MTA-STS policy file. No tokens or secrets needed.
- **No dependencies.** A composite action that runs Python from the runner image; nothing to install.
- Writes a results table to the job summary and annotations for each problem.

## Example: weekly check of your domains

```yaml
name: Email authentication
on:
  schedule:
    - cron: "0 6 * * 1"   # Mondays 06:00 UTC
  workflow_dispatch:

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: cloudek-hosting-team/dmarc-check-action@v1
        with:
          domains: |
            example.com
            example.org
          min-dmarc-policy: quarantine
          dkim-selectors: selector1, selector2
```

If the job fails, GitHub emails the workflow's owner, so a broken record is noticed within a week instead of when mail starts bouncing.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `domains` | (required) | Domains to check, separated by spaces, commas or new lines. |
| `min-dmarc-policy` | `quarantine` | Weakest DMARC policy that passes: `none`, `quarantine` or `reject`. |
| `fail-on-warning` | `false` | Also fail on warnings, such as `?all` in SPF, `pct` below 100 or no DMARC `rua`. |
| `dkim-selectors` | common selectors | Your DKIM selectors. DNS cannot list them, so give yours to get a real DKIM result. |
| `resolver` | `1.1.1.1` | DNS server to query. |

Output `result` is `pass` or `fail`.

## What fails the job

- No SPF record, more than one SPF record, `+all`, or more than 10 SPF DNS lookups.
- No DMARC record, more than one, an invalid policy, or a policy weaker than `min-dmarc-policy`.
- The domain does not exist.
- With `fail-on-warning: true`, any warning as well.

DKIM, MTA-STS, TLS-RPT and BIMI never fail the job on their own unless `fail-on-warning` is on; they are reported in the summary.

## Limits

Results reflect public DNS from the runner at the time of the run. They are not proof of delivery or compliance. The checks are the same as the [email-auth-check](https://github.com/cloudek-hosting-team/email-auth-check) command-line tool (`emailauth.py` here is a copy of it).

## Related

- [Email Health Check](https://www.cloudekhosting.com/tools/email-health-check.html): the same checks in your browser, with a score and fix advice.
- [Free IT admin tools](https://www.cloudekhosting.com/tools.html)

## Licence

MIT. See [LICENSE](LICENSE). Maintained by [Cloudek](https://www.cloudekhosting.com).
