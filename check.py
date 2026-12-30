"""Lint SPF mechanisms, direct DNS lookup budgets and DMARC policy tags offline."""

import argparse
import csv
import ipaddress
import os
import re
import sys
from pathlib import Path

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = LABEL + r"(?:\." + LABEL + r")+"


def spf(record):
    terms = record.lower().split()
    if terms[:1] != ["v=spf1"]:
        yield "invalid SPF version"
    used = 0
    modifiers = set()
    for term in terms[1:]:
        if "=" in term:
            name, value = term.split("=", 1)
            if (
                name in modifiers
                or name not in ("redirect", "exp")
                or not re.fullmatch(DOMAIN, value)
            ):
                yield "invalid SPF modifier"
            modifiers.add(name)
            used += name == "redirect"
            continue
        mech = re.sub(r"^[+?~-]", "", term)
        name = re.split("[:/]", mech)[0]
        used += name in ("a", "mx", "include", "ptr", "exists")
        if name in ("ip4", "ip6"):
            try:
                network = ipaddress.ip_network(mech.split(":", 1)[1], strict=False)
                if network.version != int(name[-1]):
                    raise ValueError
            except (ValueError, IndexError):
                yield "invalid IP network"
        elif name in ("a", "mx"):
            match = re.fullmatch(
                name + r"(?::" + DOMAIN + r")?(?:/([0-9]{1,2}))?(?://([0-9]{1,3}))?",
                mech,
            )
            if not match or int(match[1] or 0) > 32 or int(match[2] or 0) > 128:
                yield "invalid address mechanism"
        elif (
            mech != "all"
            and mech != "ptr"
            and not re.fullmatch(r"(include|exists|ptr):" + DOMAIN, mech)
        ):
            yield "invalid SPF mechanism"
    print(f"Direct DNS terms: {used}")
    if used > 10:
        yield "DNS lookup budget exceeded"


def dmarc(record):
    tags = {}
    for term in record.rstrip(";").split(";"):
        key, sep, value = term.strip().partition("=")
        key = key.strip()
        if not sep or not value.strip() or key in tags:
            yield "invalid or repeated tag"
        tags[key] = value.strip()
    if list(tags)[:2] != ["v", "p"] or tags.get("v") != "DMARC1":
        yield "expected v=DMARC1 then p"
    for key in ("p", "sp"):
        if key in tags and tags[key] not in ("none", "reject", "quarantine"):
            yield "invalid policy"
    for key in ("adkim", "aspf"):
        if key in tags and tags[key] not in ("r", "s"):
            yield "invalid alignment"
    if "pct" in tags and not re.fullmatch(r"(?:[0-9]{1,2}|100)", tags["pct"]):
        yield "invalid percentage"
    if "rua" in tags:
        for uri in tags["rua"].split(","):
            if not re.fullmatch(
                r"mailto:[^\s@,;:]+@" + DOMAIN + r"(?:![0-9]+[kmgt]?)?",
                uri.strip(),
                re.IGNORECASE | re.ASCII,
            ):
                yield "invalid rua"


def check(path):
    count = 0
    for i, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        count += 1
        for reason in (spf if line.lower().startswith("v=spf") else dmarc)(line):
            yield f"line {i}: {reason}"
    if not count:
        yield "no records"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)

    args = parser.parse_args()
    errors = 0
    try:
        for issue in check(args.path):
            errors += 1
            print("Error:", issue)
    except (OSError, ValueError, csv.Error, KeyError, RecursionError) as error:
        print("Cannot process input:", type(error).__name__)
        errors += 1
    print(f"Findings: {errors}")
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"errors={errors}", file=output)
    sys.exit(int(bool(errors)))
