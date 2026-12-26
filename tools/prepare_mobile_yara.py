"""Create paired-domain rules from a reviewed STIX catalog and a pinned NoviSpy source."""
import argparse
import base64
from datetime import datetime, timezone
import json
import ipaddress
import os
from pathlib import Path
import re
import subprocess

if __package__:
    from .prepare_reviewed_ioc import encode, package, sha256, utc_time
else:
    from prepare_reviewed_ioc import encode, package, sha256, utc_time

NOVISPY = "410b49850892a1781326cd6fe6d387ee341a7f28ac83e020f5062d8d00a331e8"
COMPONENT = "guard-reviewed-mobile-yara"
APP = re.compile(r"\[app:id\s*=\s*'([a-zA-Z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+){2,})'\]")
ADDRESS = re.compile(r"\[ipv4-addr:value\s*=\s*'([0-9.]{7,15})'\]")
DOMAIN = re.compile(r"\[domain-name:value\s*=\s*'([A-Za-z0-9.-]{8,253})'\]")


def render(review, inputs, novispy):
    if sha256(novispy) != NOVISPY:
        raise ValueError("unreviewed NoviSpy source")
    package(review, inputs)
    rules = [novispy.rstrip().decode(), "// Guard derivatives. Two distinct domains from the same reviewed collection."]
    cutoff = utc_time(review["reviewed"])
    for i, row in enumerate(review["collections"]):
        data = (inputs / f"{i:02}.stix2").read_bytes()
        if sha256(data) != row["sha256"]:
            raise ValueError("reviewed input changed")
        names = set()
        addresses = set()
        apps = set()
        for obj in json.loads(data)["objects"]:
            if obj["type"] != "indicator" or obj.get("revoked") or obj.get("valid_until") or utc_time(obj["valid_from"]) > cutoff:
                continue
            app = APP.fullmatch(obj["pattern"])
            if app and 12 <= len(app[1]) <= 180:
                apps.add(app[1])
            address = ADDRESS.fullmatch(obj["pattern"])
            if address:
                ip = ipaddress.IPv4Address(address[1])
                if ip.is_global and not ip.is_multicast:
                    addresses.add(str(ip))
            match = DOMAIN.fullmatch(obj["pattern"])
            if match and re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}", match[1].lower()):
                names.add(match[1].lower())
        # A single hostname must not satisfy the threshold through a matching suffix.
        names = sorted(n for n in names if not any(n[j+1:] in names for j,c in enumerate(n) if c == "."))
        campaign = re.sub("[^A-Za-z0-9_]", "_", row["campaign"])[:60]
        # In a DEX string table require both forms of the same reviewed ID.
        # A class path alone may belong to a bundled library.
        ordered = sorted(apps)
        for start in range(0, len(ordered), 96):
            chunk = ordered[start:start+96]
            rules.append(f'rule Guard_DEX_Context_{campaign}_{i}_{start//96} {{\n meta:\n  source_sha256 = "{row["sha256"]}"\n strings:')
            clauses = []
            for j, app in enumerate(chunk):
                rules.append(f'  $name{j} = "{app}\\x00" ascii')
                rules.append(f'  $class{j} = "L{app.replace(".", "/")}/" ascii')
                clauses.append(f'($name{j} and $class{j})')
            rules.append(' condition:\n  uint32(0) == 0x0a786564 and (' + ' or '.join(clauses) + ')\n}')
        if len(addresses) > 512:
            raise ValueError("review large IPv4 collection before generating rules")
        if len(addresses) >= 2:
            rules.append(f'rule Guard_IP_Context_{campaign}_{i} {{\n meta:\n  source_sha256 = "{row["sha256"]}"\n strings:')
            rules.extend(f'  $ip{j} = "{ip}" ascii wide fullword' for j, ip in enumerate(sorted(addresses)))
            rules.append(' condition:\n  2 of them\n}')
        for part, start in enumerate(range(0, len(names), 512)):
            chunk = names[start:start+512]
            if len(chunk) < 2:
                continue
            rules.append(f'rule Guard_Context_{campaign}_{i}_{part} {{\n meta:\n  source_sha256 = "{row["sha256"]}"\n strings:')
            rules.extend(f'  $d{j} = "{name}" ascii wide fullword nocase' for j,name in enumerate(chunk))
            rules.append(' condition:\n  2 of them\n}')
    result = ("\n".join(rules) + "\n").encode()
    if len(result) > 1 << 20 or len(rules) == 2:
        raise ValueError("invalid mobile YARA package")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("review", "inputs", "novispy", "output", "key"):
        parser.add_argument("--"+flag, type=Path, required=True)
    parser.add_argument("--sequence", type=int, required=True)
    args = parser.parse_args()
    review = json.loads(args.review.read_bytes())
    if not utc_time(review["reviewed"]) <= datetime.now(timezone.utc) < utc_time(review["expires"]) or args.sequence <= 0:
        raise ValueError("invalid review interval or sequence")
    rules = render(review, args.inputs, args.novispy.read_bytes())
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    meta = args.output / "metadata.json"
    meta.write_bytes(encode(dict(schema=1, sequence=args.sequence, expires=review["expires"], sha256=sha256(rules),
                                 license=review["license"], component=COMPONENT)))
    signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", args.key, "-in", meta], timeout=15)
    if len(signature) != 64:
        raise ValueError("expected Ed25519")
    (args.output / "metadata.sig").write_bytes(base64.b64encode(signature))
    (args.output / "rules.yar").write_bytes(rules)
    print(len(rules), "bytes,", len(re.findall(rb"(?m)^rule ", rules)), "rules")


if __name__ == "__main__":
    main()
