"""Small host-side CLI. Python 3 standard library + Docker Compose."""

import argparse, subprocess, hashlib, ipaddress, ssl, os, sys
from pathlib import Path

os.chdir(Path(__file__).resolve().parent)


def compose(*args, capture=False):
    return subprocess.run(
        ["docker", "compose", *args],
        check=True,
        stdout=subprocess.PIPE if capture else None,
    ).stdout


def fingerprint(data):
    text = data.decode("ascii").strip()
    if text.count("-----BEGIN") != 1:
        raise ValueError("Expected one public certificate")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(text)).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="op", required=True)
    for op in ("up", "export", "trust", "revoke"):
        sub = commands.add_parser(op)
        if op in ("trust", "revoke"):
            sub.add_argument("ip", type=ipaddress.IPv4Address)
        if op in ("trust", "export"):
            sub.add_argument("file", type=Path)
        if op == "trust":
            sub.add_argument("sha256")
    args = parser.parse_args()
    directory = Path("trust")
    directory.mkdir(exist_ok=True)
    if args.op == "up":
        if not Path(".env").exists():
            with open(".env", "xb") as out:
                out.write(Path(".env.example").read_bytes())
        compose("build", "dns")
        compose("up", "-d", "--pull", "never")
        print("http://127.0.0.1:53057/")
    elif args.op == "export":
        data = compose(
            "exec", "-T", "dns", "cat", "/data/identity/node.crt", capture=True
        )
        digest = fingerprint(data)
        with args.file.open("xb") as out:
            out.write(data)
        print(digest)
    else:
        pin = directory / f"{args.ip}_53054.crt"
        if args.op == "trust":
            data = args.file.read_bytes()
            if fingerprint(data) != args.sha256.lower().replace(":", ""):
                sys.exit("Certificate fingerprint mismatch")
            with pin.open("xb") as out:
                out.write(data)
        else:
            pin.unlink()
        print(
            "Update PEERS in .env if needed, then run docker compose up -d --force-recreate --pull never"
        )


if __name__ == "__main__":
    main()
