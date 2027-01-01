#!/usr/bin/env python3
"""Safe WAL-aware online backup and SHA-256 verified restore utility for SENTINEL."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sqlite3
import tempfile
import zipfile


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_backup(data_dir: str = "data", out_zip: str = "sentinel_backup.zip") -> dict[str, int | str]:
    """Create a zip archive using sqlite3.Connection.backup() plus ChromaDB and custom rules."""
    abs_data = os.path.abspath(data_dir)
    if not os.path.isdir(abs_data):
        raise FileNotFoundError(f"Data directory not found: {abs_data}")

    files: dict[str, bytes] = {}
    db_file = os.path.join(abs_data, "sentinel.db")
    if os.path.isfile(db_file):
        with tempfile.TemporaryDirectory(prefix="sentinel_bkp_") as tmpdir:
            snap_db = os.path.join(tmpdir, "sentinel.db")
            src_conn = sqlite3.connect(db_file, timeout=15.0)
            dst_conn = sqlite3.connect(snap_db)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
            with open(snap_db, "rb") as fh:
                files["data/sentinel.db"] = fh.read()

    for sub in ("chroma_db", "custom_rules"):
        sub_dir = os.path.join(abs_data, sub)
        if not os.path.isdir(sub_dir):
            continue
        for root, _, names in os.walk(sub_dir):
            for name in sorted(names):
                full_p = os.path.join(root, name)
                rel_p = os.path.relpath(full_p, os.path.dirname(abs_data)).replace("\\", "/")
                with open(full_p, "rb") as fh:
                    files[rel_p] = fh.read()

    manifest = [f"{_sha256_bytes(content)}  {name}" for name, content in sorted(files.items())]
    files["MANIFEST.sha256"] = ("\n".join(manifest) + ("\n" if manifest else "")).encode("utf-8")

    out_abs = os.path.abspath(out_zip)
    os.makedirs(os.path.dirname(out_abs), exist_ok=True)
    with zipfile.ZipFile(out_abs, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in sorted(files.items()):
            zf.writestr(name, content)

    return {"archive": out_abs, "files_archived": max(0, len(files) - 1)}


def restore_backup(in_zip: str, data_dir: str = "data", verify_only: bool = False) -> dict[str, int | str | bool]:
    """Verify MANIFEST.sha256 integrity and optionally restore SQLite, ChromaDB, and custom rules."""
    in_abs = os.path.abspath(in_zip)
    if not os.path.isfile(in_abs) or not zipfile.is_zipfile(in_abs):
        raise FileNotFoundError(f"Backup archive missing or invalid ZIP: {in_abs}")

    abs_data = os.path.abspath(data_dir)
    base_parent = os.path.dirname(abs_data)
    with zipfile.ZipFile(in_abs, "r") as zf:
        names = set(zf.namelist())
        if "MANIFEST.sha256" not in names:
            raise ValueError("Backup archive missing MANIFEST.sha256")
        manifest_lines = [ln.strip() for ln in zf.read("MANIFEST.sha256").decode("utf-8").splitlines() if ln.strip()]
        expected: dict[str, str] = {}
        for line in manifest_lines:
            parts = line.split(None, 1)
            if len(parts) != 2:
                raise ValueError(f"Malformed MANIFEST line: {line}")
            expected[parts[1]] = parts[0]

        for rel_name, want_hash in expected.items():
            if rel_name not in names:
                raise ValueError(f"Missing archived file from manifest: {rel_name}")
            if not rel_name.startswith("data/") or ".." in rel_name.split("/"):
                raise ValueError(f"Unsafe archive path rejected: {rel_name}")
            actual = _sha256_bytes(zf.read(rel_name))
            if actual != want_hash:
                raise ValueError(f"Checksum mismatch for {rel_name}")

        if not verify_only:
            os.makedirs(abs_data, exist_ok=True)
            for rel_name in expected:
                rel_inside = rel_name[len("data/"):]
                dest = os.path.realpath(os.path.join(abs_data, rel_inside))
                if not dest.startswith(os.path.realpath(abs_data) + os.sep):
                    raise ValueError(f"Path escape rejected: {rel_name}")
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with zf.open(rel_name, "r") as src_f, open(dest, "wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)

    return {"archive": in_abs, "verified": True, "verify_only": verify_only, "files_verified": len(expected)}


def main() -> int:
    parser = argparse.ArgumentParser(description="SENTINEL WAL SQLite + ChromaDB Backup & Restore Utility")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bkp = sub.add_parser("backup", help="Create consistent WAL SQLite + ChromaDB + custom rules backup ZIP")
    p_bkp.add_argument("--data-dir", default="data")
    p_bkp.add_argument("--out", default="sentinel_backup.zip")

    p_rst = sub.add_parser("restore", help="Verify checksums and restore SENTINEL data directory from backup ZIP")
    p_rst.add_argument("--in", dest="in_zip", required=True)
    p_rst.add_argument("--data-dir", default="data")
    p_rst.add_argument("--verify-only", action="store_true")

    args = parser.parse_args()
    if args.cmd == "backup":
        res = create_backup(data_dir=args.data_dir, out_zip=args.out)
    else:
        res = restore_backup(in_zip=args.in_zip, data_dir=args.data_dir, verify_only=args.verify_only)
    print(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
