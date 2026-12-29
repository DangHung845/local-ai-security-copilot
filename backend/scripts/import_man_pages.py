"""Export selected locally installed man pages as Markdown for the knowledge base.

Requires `man` and `col` (commonly provided by man-db and bsdextrautils).
The exported text is generated from the manuals installed on the machine that
runs this script; versions and available pages can differ between systems.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT = BASE_DIR / "knowledge_base" / "man_pages"

# Keep the initial import focused on local network inspection, system logs,
# SSH client configuration, and TLS diagnostics.
PAGES = {
    "nmap": ("Nmap reference manual", "1"),
    "suricata": ("Suricata network security engine", "1"),
    "iptables": ("iptables packet filtering administration", "8"),
    "iptables-extensions": ("iptables packet matching and target extensions", "8"),
    "wireshark": ("Wireshark network protocol analyzer", "1"),
    "tshark": ("TShark command-line network protocol analyzer", "1"),
    "ss": ("Socket statistics utility", "8"),
    "ip": ("IP routing and network device utility", "8"),
    "ip-address": ("IP address management", "8"),
    "ip-route": ("IP route management", "8"),
    "ip-netns": ("IP network namespace management", "8"),
    "journalctl": ("Query the systemd journal", "1"),
    "ssh_config": ("OpenSSH client configuration file", "5"),
    "ssh-keygen": ("OpenSSH authentication key utility", "1"),
    "openssl": ("OpenSSL command-line tool", "1ssl"),
    "curl": ("Transfer data with URLs", "1"),
}

HEADINGS = {
    "NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "COMMANDS", "EXAMPLES",
    "ENVIRONMENT", "FILES", "EXIT STATUS", "SECURITY", "NOTES", "BUGS",
    "SEE ALSO", "AUTHOR", "AUTHORS", "AUTHORS / CONTRIBUTORS", "COPYRIGHT",
    "HISTORY", "VERSION", "LEGAL NOTICES", "WWW", "CAVEATS", "LIMITATIONS",
    "PROTOCOLS", "URL", "GLOB", "CONFIGURATION FILE", "SSH CONFIGURATION FILES",
}
NOISE_HEADINGS = {"author", "authors", "authors / contributors", "copyright", "version", "legal notices", "www"}


def remove_sections(lines: list[str], headings: set[str]) -> list[str]:
    """Remove metadata sections while retaining later same-level manual content."""
    heading_re = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
    out: list[str] = []
    skip_level: int | None = None
    for line in lines:
        m = heading_re.match(line)
        if skip_level is not None:
            if m and len(m.group(1)) <= skip_level:
                skip_level = None
            else:
                continue
        if m:
            title = re.sub(r"[.*_`]", "", m.group(2)).strip().rstrip(".: ").casefold()
            if title in headings:
                skip_level = len(m.group(1))
                continue
        out.append(line)
    return out


def render(page: str, section: str, man_root: Path | None = None) -> str:
    env = {**os.environ, "MANPAGER": "cat", "LC_ALL": "C"}
    source = ["man", "-P", "cat"]
    if man_root:
        local_page = man_root / f"man{section}" / f"{page}.{section}.gz"
        if local_page.is_file():
            source.extend(["-l", str(local_page)])
        else:
            source.append(page)
    else:
        source.append(page)
    result = subprocess.run(
        source, capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=env,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f"man {page} exited {result.returncode}")
    clean = subprocess.run(
        ["col", "-bx"], input=result.stdout, capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=True,
    ).stdout
    clean = clean.replace("\u00ad", "").replace("\u2010", "-")
    lines: list[str] = []
    for line in clean.splitlines():
        line = re.sub(r"[ \t]+$", "", line)
        if not line.strip():
            if lines and lines[-1] != "":
                lines.append("")
            continue
        heading = line.strip()
        if not line.startswith(" ") and heading.upper() == heading and heading in HEADINGS:
            lines.append(f"## {heading.title()}")
        else:
            lines.append(line)
    # The first and last rendered lines are the conventional man-page running
    # header and footer, not part of the command documentation.
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and re.match(r"^[A-Z0-9_.-]+\([1-9][A-Z0-9]*\)\s+.+\s+[A-Z0-9_.-]+\([1-9][A-Z0-9]*\)$", lines[0].strip()):
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    has_date = re.search(
        r"\b(?:19|20)\d{2}[-/]\d{1,2}[-/]\d{1,4}\b|"
        r"\b\d{1,2}/\d{1,2}/(?:19|20)\d{2}\b|"
        r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}\b|"
        r"\b\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+(?:19|20)\d{2}\b",
        lines[-1], re.I,
    ) if lines else None
    if lines and has_date and re.search(r"[A-Z0-9_.-]+\([1-9][A-Z0-9]*\)\s*$", lines[-1]):
        lines.pop()
    lines = remove_sections(lines, NOISE_HEADINGS | ({"history"} if page == "ip" else set()))
    return "\n".join(lines).strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--man-root", type=Path, help="optional extracted /usr/share/man directory")
    parser.add_argument("--source-label", default="locally installed system manuals",
                        help="provenance label recorded in each generated document")
    parser.add_argument("pages", nargs="*", choices=sorted(PAGES), help="default: export all listed pages")
    args = parser.parse_args()
    selected = args.pages or list(PAGES)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for page in selected:
        title, section = PAGES[page]
        try:
            body = render(page, section, args.man_root)
        except RuntimeError as exc:
            print(f"Skipping {page}({section}): {exc}")
            continue
        path = args.output_dir / f"{page.replace('_', '-')}.md"
        document = (
            f"# {title}\n\n"
            "<!--\n"
            f"Man page: `{page}({section})`. Source: {args.source_label}.\n"
            f"Refresh with `python scripts/import_man_pages.py`; available versions depend on the host.\n"
            "-->\n\n"
            f"{body}\n"
        )
        path.write_text(document, encoding="utf-8")
        print(f"Wrote {path.relative_to(BASE_DIR)} ({len(document)} characters)")


if __name__ == "__main__":
    main()
