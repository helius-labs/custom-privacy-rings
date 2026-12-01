#!/usr/bin/env python3
"""Prepare local proving keys without publishing a release.

Existing catalog keys are downloaded and hash checked. New circuits use gnark's
single-party production setup, matching the pinned protocol tooling. No setup
randomness is persisted. Run the key-loaded checks before exporting/publishing.
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import subprocess
import time
import urllib.parse
import urllib.request
from ring_key_layout import LOCK, ROOT, catalog, digest, key_file

MAX_KEY_BYTES = 2 * 1024 * 1024 * 1024


def check_https_url(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError("Key download URL must use https")


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        check_https_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def download_key(url, destination, expected_size):
    check_https_url(url)
    limit = MAX_KEY_BYTES
    if expected_size is not None:
        if (
            isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or expected_size <= 0
            or expected_size > MAX_KEY_BYTES
        ):
            raise RuntimeError("Pinned key size out of bounds")
        limit = expected_size
    opener = urllib.request.build_opener(HttpsOnlyRedirectHandler)
    try:
        with opener.open(url, timeout=60) as source, destination.open("wb") as out:
            header_len = source.headers.get("Content-Length")
            if header_len is not None:
                try:
                    declared = int(header_len)
                except ValueError as exc:
                    raise RuntimeError("Invalid Content-Length header") from exc
                if declared < 0 or declared > limit:
                    raise RuntimeError("Downloaded key exceeds size bound")
            total = 0
            while True:
                remaining = limit - total
                chunk = source.read(min(1024 * 1024, remaining + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise RuntimeError("Downloaded key exceeds size bound")
                out.write(chunk)
        if expected_size is not None and total != expected_size:
            raise RuntimeError("Downloaded key size mismatch")
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys-dir", type=pathlib.Path, default=ROOT / "target/circuit-policy-keys")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--fresh", action="store_true", help="set up each missing key instead of downloading its pin")
    args = parser.parse_args()
    args.keys_dir = args.keys_dir.resolve()
    args.keys_dir.mkdir(parents=True, exist_ok=True)
    keys = catalog()
    lock = json.loads(LOCK.read_text())
    downloads = {} if args.fresh else lock["keys"]

    def existing(key):
        path = args.keys_dir / key_file(key)
        return path.name, digest(path) if path.exists() else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        found = {name: sha256 for name, sha256 in pool.map(existing, keys) if sha256 is not None}

    def record(name):
        return args.keys_dir / (name + ".sha256")

    def known(name, sha256):
        if name in downloads:
            return sha256 == downloads[name]["sha256"]
        recorded = record(name).read_text().strip() if record(name).exists() else None
        return sha256 in (lock["keys"].get(name, {}).get("sha256"), recorded)

    unknown = sorted(name for name, sha256 in found.items() if not known(name, sha256))
    if unknown:
        raise SystemExit("Existing keys match no lock pin or setup record, remove them: " + ", ".join(unknown))
    if any(key_file(key) not in found and key_file(key) not in downloads for key in keys):
        subprocess.run(["just", "build-prover-server"], cwd=ROOT, check=True)

    def prepare(key):
        name = key["Circuit"]
        filename = key_file(key)
        path = args.keys_dir / filename
        pinned = downloads.get(filename)
        start = time.monotonic()
        sha256 = found.get(filename)
        if sha256 is None:
            staging = args.keys_dir / ".setup"
            staging.mkdir(exist_ok=True)
            temporary = staging / filename
            if pinned is not None:
                url = lock["release"] + "/" + filename
                download_key(url, temporary, pinned.get("size"))
            else:
                with (args.keys_dir / (filename + ".log")).open("w") as log:
                    subprocess.run(
                        [str(ROOT / "target/prover-server"), "setup-" + name, "--output", str(temporary)],
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        check=True,
                        env={**os.environ, "GOMAXPROCS": "4"},
                    )
            sha256 = digest(temporary)
            if pinned is not None and sha256 != pinned["sha256"]:
                raise RuntimeError("Downloaded key hash mismatch: " + filename)
            if pinned is None:
                record(filename).write_text(sha256 + "\n")
            temporary.replace(path)
        size = path.stat().st_size
        print(f"{filename}: {size} bytes, {time.monotonic() - start:.1f}s", flush=True)
        return filename, {"sha256": sha256, "size": size, "source": "release"}

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        entries = dict(pool.map(prepare, keys))
    manifest = {"keys": dict(sorted(entries.items()))}
    (args.keys_dir / "prepared-keys.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("Local keys prepared. Nothing published.", flush=True)


if __name__ == "__main__":
    main()
