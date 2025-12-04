#!/usr/bin/env python3

import sys
from urllib.parse import urlparse, parse_qs, unquote_plus
from datetime import datetime, timezone, timedelta
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree
from rich import box


def get_param(params, key):
    return params.get(key, [""])[0]


def parse_sigv4(params):
    if "X-Amz-Algorithm" not in params or "X-Amz-Credential" not in params:
        return None

    cred_parts = get_param(params, "X-Amz-Credential").split("/")

    signed_at = None
    if date_raw := get_param(params, "X-Amz-Date"):
        try:
            signed_at = datetime.strptime(date_raw, "%Y%m%dT%H%M%SZ").replace(
                tzinfo=timezone.utc
            )
        except Exception:
            pass

    expires_seconds = None
    if exp_raw := get_param(params, "X-Amz-Expires"):
        try:
            expires_seconds = int(exp_raw)
        except Exception:
            pass

    return {
        "algorithm": get_param(params, "X-Amz-Algorithm"),
        "access_key_id": cred_parts[0] if cred_parts else None,
        "region": cred_parts[2] if len(cred_parts) > 2 else None,
        "service": cred_parts[3] if len(cred_parts) > 3 else None,
        "signed_at": signed_at,
        "expires_seconds": expires_seconds,
        "expires_at": signed_at + timedelta(seconds=expires_seconds)
        if signed_at and expires_seconds
        else None,
        "signed_headers": get_param(params, "X-Amz-SignedHeaders"),
        "signature": get_param(params, "X-Amz-Signature"),
        "has_token": bool(get_param(params, "X-Amz-Security-Token")),
        "payload_hash": get_param(params, "X-Amz-Content-Sha256") or None,
    }


def parse_sigv2(params):
    if "AWSAccessKeyId" not in params or "Signature" not in params:
        return None

    expires_at = None
    if exp_raw := get_param(params, "Expires"):
        try:
            expires_at = datetime.fromtimestamp(int(exp_raw), tz=timezone.utc)
        except Exception:
            pass

    return {
        "access_key_id": get_param(params, "AWSAccessKeyId"),
        "signature": get_param(params, "Signature"),
        "expires_at": expires_at,
    }


def format_dt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC") if dt else "N/A"


def format_delta(delta):
    if not delta:
        return "N/A"
    secs = int(delta.total_seconds())
    sign = "-" if secs < 0 else ""
    secs = abs(secs)
    d, rem = divmod(secs, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if s or not parts:
        parts.append(f"{s}s")
    return sign + " ".join(parts)


def infer_bucket_key(parsed):
    host = parsed.netloc
    path = parsed.path.lstrip("/")

    if ".s3." in host or (
        not host.startswith("s3-") and host.endswith(".amazonaws.com")
    ):
        return host.split(".")[0], path or None

    if host.startswith("s3.") or host == "s3.amazonaws.com" or host.startswith("s3-"):
        parts = path.split("/", 1)
        return (parts[0], parts[1] or None) if len(parts) == 2 else (None, None)

    return None, None


def make_table(rows):
    t = Table(show_header=False, box=box.ROUNDED, padding=(0, 1))
    t.add_column(style="cyan bold")
    t.add_column()
    for k, v in rows:
        t.add_row(k, v)
    return t


def pretty_print(url):
    console = Console()
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    bucket, key = infer_bucket_key(parsed)
    console.print(
        Panel(
            make_table(
                [
                    ("Bucket", bucket or "[dim]Unknown[/dim]"),
                    ("Key", key or "[dim]Unknown[/dim]"),
                ]
            ),
            title="[bold green]S3[/bold green]",
            border_style="green",
        )
    )

    sig4 = parse_sigv4(params)
    sig2 = parse_sigv2(params)

    if not sig4 and not sig2:
        console.print(Panel("[red]Unknown signature[/red]", border_style="red"))
        return

    now = datetime.now(timezone.utc)

    if sig4:
        console.print(
            Panel(
                make_table(
                    [
                        ("Access Key", sig4["access_key_id"] or "[dim]N/A[/dim]"),
                        (
                            "Region",
                            f"[bold]{sig4['region']}[/bold]"
                            if sig4["region"]
                            else "[dim]N/A[/dim]",
                        ),
                        ("Service", sig4["service"] or "[dim]N/A[/dim]"),
                    ]
                ),
                title="[bold magenta]SigV4 Credentials[/bold magenta]",
                border_style="magenta",
            )
        )

        rows = [
            ("Signed", format_dt(sig4["signed_at"])),
            (
                "Expires in",
                f"{sig4['expires_seconds']}s"
                if sig4["expires_seconds"]
                else "[dim]N/A[/dim]",
            ),
            ("Expires at", format_dt(sig4["expires_at"])),
        ]

        if sig4["expires_at"]:
            delta = sig4["expires_at"] - now
            expired = delta.total_seconds() < 0
            rows += [
                (
                    "Remaining",
                    f"[{'red' if expired else 'green'}]{format_delta(delta)}[/{'red' if expired else 'green'}]",
                ),
                (
                    "Status",
                    "[red bold]EXPIRED[/red bold]"
                    if expired
                    else "[green bold]VALID[/green bold]",
                ),
            ]
            if sig4["has_token"]:
                rows.append(("Note", "[yellow]Temp creds[/yellow]"))

        console.print(
            Panel(
                make_table(rows),
                title="[bold yellow]Timing[/bold yellow]",
                border_style="yellow",
            )
        )

        console.print(
            Panel(
                make_table(
                    [
                        ("Algorithm", sig4["algorithm"] or "[dim]N/A[/dim]"),
                        ("Headers", sig4["signed_headers"] or "[dim]N/A[/dim]"),
                        (
                            "Token",
                            "[green]Yes[/green]"
                            if sig4["has_token"]
                            else "[dim]No[/dim]",
                        ),
                        ("Payload", sig4["payload_hash"] or "[dim]N/A[/dim]"),
                    ]
                ),
                title="[bold cyan]Signature[/bold cyan]",
                border_style="cyan",
            )
        )

    if sig2:
        console.print(
            Panel(
                make_table(
                    [
                        ("Access Key", sig2["access_key_id"] or "[dim]N/A[/dim]"),
                    ]
                ),
                title="[bold magenta]SigV2 Credentials[/bold magenta]",
                border_style="magenta",
            )
        )

        rows = [("Expires", format_dt(sig2["expires_at"]))]
        if sig2["expires_at"]:
            delta = sig2["expires_at"] - now
            expired = delta.total_seconds() < 0
            rows += [
                (
                    "Remaining",
                    f"[{'red' if expired else 'green'}]{format_delta(delta)}[/{'red' if expired else 'green'}]",
                ),
                (
                    "Status",
                    "[red bold]EXPIRED[/red bold]"
                    if expired
                    else "[green bold]VALID[/green bold]",
                ),
            ]

        console.print(
            Panel(
                make_table(rows),
                title="[bold yellow]Timing[/bold yellow]",
                border_style="yellow",
            )
        )

    tree = Tree("[bold]Params[/bold]")
    for k in sorted(params.keys()):
        vals = [unquote_plus(v) for v in params[k]]
        for v in vals:
            tree.add(
                f"[cyan]{k}[/cyan] = [dim]{v[:100]}{'...' if len(v) > 100 else ''}[/dim]"
            )
    console.print(Panel(tree, border_style="white"))


def main():
    if len(sys.argv) < 2:
        print("Usage: s3inspect <url>")
        sys.exit(1)
    pretty_print(sys.argv[1])


if __name__ == "__main__":
    main()
