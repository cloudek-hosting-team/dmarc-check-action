#!/usr/bin/env python3
"""GitHub Action entry point: run email-auth-check and apply the action's rules."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emailauth as ea  # noqa: E402

LEVELS = {"none": 0, "quarantine": 1, "reject": 2}


def gh_escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main() -> int:
    domains = [d for d in os.environ.get("INPUT_DOMAINS", "").replace(",", " ").split() if d]
    min_policy = os.environ.get("INPUT_MIN_DMARC_POLICY", "quarantine").strip().lower()
    fail_on_warning = os.environ.get("INPUT_FAIL_ON_WARNING", "false").strip().lower() == "true"
    selectors = [s for s in os.environ.get("INPUT_DKIM_SELECTORS", "").replace(",", " ").split() if s] or ea.DEFAULT_SELECTORS
    resolver = ea.Resolver(os.environ.get("INPUT_RESOLVER", "").strip() or "1.1.1.1")
    if not domains:
        print("::error::Input 'domains' is empty")
        return 2
    if min_policy not in LEVELS:
        print(f"::error::min-dmarc-policy must be none, quarantine or reject (got {min_policy})")
        return 2

    failed = False
    summary = ["| Domain | Check | Result | Detail |", "|---|---|---|---|"]
    for raw in domains:
        try:
            domain = ea.normalise_domain(raw)
        except ValueError as exc:
            print(f"::error::{gh_escape(str(exc))}")
            failed = True
            continue
        findings = ea.run_checks(domain, resolver, selectors)
        for f in findings:
            status = f.status
            if f.check == "DMARC" and f.records:
                policy = ea.parse_tags(f.records[0]).get("p", "").lower()
                if LEVELS.get(policy, -1) < LEVELS[min_policy]:
                    status = "fail"
                    f.summary += f" Required at least p={min_policy}."
            if status == "fail" or (status == "warn" and fail_on_warning):
                failed = True
                print(f"::error title={domain} {f.check}::{gh_escape(f.summary)}")
            elif status == "warn":
                print(f"::warning title={domain} {f.check}::{gh_escape(f.summary)}")
            else:
                print(f"{domain} {f.check}: {status} - {f.summary}")
            summary.append(f"| {domain} | {f.check} | {status.upper()} | {f.summary.replace('|', '/')} |")

    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("### Email authentication check\n\n" + "\n".join(summary) + "\n\n"
                     "Public DNS at the time of the run. Made with "
                     "[email-auth-check](https://github.com/cloudek-hosting-team/email-auth-check).\n")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"result={'fail' if failed else 'pass'}\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
