"""Command line:
warden audit verify | warden audit demo --count 20 | warden report --format pdf -o r.pdf
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from warden_common.settings import Settings

from warden_core.audit import AuditWriter, OpenBaoTransitSigner, SigningError, verify_chain


def _signer(s: Settings) -> OpenBaoTransitSigner:
    return OpenBaoTransitSigner(
        s.openbao_host_addr, s.openbao_dev_root_token, s.warden_audit_signing_key
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="warden")
    sub = parser.add_subparsers(dest="group", required=True)
    audit = sub.add_parser("audit", help="audit log tools").add_subparsers(
        dest="cmd", required=True
    )

    v = audit.add_parser("verify", help="recompute the hash chain and check every signature")
    v.add_argument("--checkpoints", type=Path, default=Path("exports/checkpoints.jsonl"))

    d = audit.add_parser("demo", help="write demo events (dev only)")
    d.add_argument("--count", type=int, default=10)

    rep = sub.add_parser("report", help="compliance report (ARCHITECTURE 12)")
    rep.add_argument("--from", dest="start", help="YYYY-MM-DD (default: 30 days before --to)")
    rep.add_argument("--to", dest="end", help="YYYY-MM-DD, inclusive (default: now)")
    rep.add_argument("--format", choices=["md", "html", "pdf"], default="md")
    rep.add_argument("-o", "--output", type=Path, help="file to write (default: stdout for md)")

    args = parser.parse_args(argv)
    try:
        return _run(args)
    except SigningError as exc:
        print(f"FAILED (fail closed, nothing written): {exc}", file=sys.stderr)
        print("Is the stack running? Try: make up", file=sys.stderr)
        return 1


def _run(args: argparse.Namespace) -> int:
    s = Settings()

    if args.group == "report":
        from warden_core.services import reports

        period = reports.parse_period(args.start, args.end)
        report = reports.generate(
            s.warden_app_db_url, _signer(s), *period, tool_runner_runtime=s.tool_runner_runtime
        )
        content, _, _ = reports.render(report, args.format)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_bytes(content)
            print(f"{args.output}: audit chain {report.chain_status}")
        elif args.format == "pdf":
            print("--format pdf needs -o FILE", file=sys.stderr)
            return 2
        else:
            sys.stdout.write(content.decode())
        return 0 if report.chain_status == "OK" else 1

    if args.cmd == "verify":
        result = verify_chain(s.warden_app_db_url, _signer(s), args.checkpoints)
        print(result)
        return 0 if result.ok else 1

    if args.cmd == "demo":
        writer = AuditWriter(
            s.warden_app_db_url, _signer(s), checkpoint_path=Path("exports/checkpoints.jsonl")
        )
        for i in range(args.count):
            e = writer.append(
                "POLICY_DECISION",
                {"tool": "send_email", "effect": "allow", "demo": i},
                trace_id=f"demo-{i:04d}",
                agent_id="finance-assistant",
                actor_sub="anita",
            )
            print(f"seq {e.seq}  {e.entry_hash[:16]}…  {e.signature[:24]}…")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
