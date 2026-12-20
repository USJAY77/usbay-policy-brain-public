"""Fail-closed preflight and bounded receipts for the projected CI component."""

from __future__ import annotations

import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import re
import resource
import socket
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET


UNIT_MODULES = (
    "test_rfc3161_crypto_native", "test_rfc3161_temporal_revocation",
    "test_export_timestamp_v2", "test_rfc3161_projection", "test_public_x509_fixtures",
    "test_export_input_contract", "test_export_intake_v2",
)
EXPORT_CASES = {
    "test_native_timestamp_and_complete_export_verify_without_input_writes",
    "test_substituted_export_rejected_even_for_unsigned_report",
    "test_valid_native_proof_cannot_replace_export_verification[invalid_export_signature]",
    "test_missing_separate_release_authority",
    "test_release_cannot_be_taken_from_the_package",
    "test_caller_cannot_change_tenant_bound_to_the_release",
    "test_production_cannot_request_synthetic_review",
    *(f"test_invalid_native_evidence_blocks_complete_export[{fault}]" for fault in (
        "timestamp_signature", "package_signature", "revoked", "stale", "policy",
    )),
}


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def emit(receipt):
    print(json.dumps(receipt, sort_keys=True))


def isolation(host_namespaces):
    require(sys.platform == "linux" and os.getuid() != 0 and not os.getgroups(),
            "NATIVE_ISOLATION_IDENTITY_INVALID")
    names = {name: os.readlink(f"/proc/self/ns/{name}") for name in ("net", "pid", "mnt")}
    require(len(host_namespaces) == 3 and all(
        re.fullmatch(rf"{name}:\[[0-9]+\]", host) and observed != host
        for (name, observed), host in zip(names.items(), host_namespaces, strict=True)
    ), "NATIVE_NAMESPACE_NOT_ISOLATED")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    require(status.get("NoNewPrivs", "").strip() == "1"
            and all(int(status[name], 16) == 0 for name in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")),
            "NATIVE_CAPABILITY_BOUNDARY_INVALID")
    mount_lines = (line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines())
    private_run = False
    for fields in mount_lines:
        if fields[4] == "/run":
            private_run = fields[fields.index("-") + 1] == "tmpfs" and {
                "nosuid", "nodev", "noexec",
            } <= set(fields[5].split(","))
    require(private_run, "NATIVE_RUNTIME_SOCKET_MASK_REQUIRED")
    interfaces = sorted(name for _, name in socket.if_nameindex())
    require(interfaces == ["lo"], "NATIVE_NETWORK_INTERFACE_MISMATCH")
    for family in ("-4", "-6"):
        routes = json.loads(subprocess.check_output(
            ["ip", "-j", family, "route", "show", "table", "all"], text=True, timeout=5,
        ))
        require(type(routes) is list and all(
            route.get("dev") == "lo" and route.get("table") == "local" for route in routes
        ), "NATIVE_EXTERNAL_ROUTE_PRESENT")
    # Verify the exact existing production-verifier address-space cap in a
    # disposable process. The sanitizer launcher retains its distinct profile.
    cap = 536870912
    current = resource.getrlimit(resource.RLIMIT_AS)
    require(all(limit == resource.RLIM_INFINITY or limit >= cap for limit in current),
            "NATIVE_ADDRESS_SPACE_PROFILE_UNSUPPORTED")
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
    require(resource.getrlimit(resource.RLIMIT_AS) == (cap, cap), "NATIVE_ADDRESS_SPACE_LIMIT_UNVERIFIED")
    emit({"result": "PASS", "namespaces": names, "interfaces": interfaces, "main_routes": 0,
          "capabilities": 0, "no_new_privs": True, "run_tmpfs": True, "verified_child_rlimit_as": cap})


def dependencies(wheelhouse):
    from packaging.utils import canonicalize_name, parse_wheel_filename

    raw = Path("requirements-ci.txt").read_bytes()
    pins = {}
    for entry in raw.decode("ascii").replace("\\\n", "").splitlines():
        entry = entry.strip()
        if not entry or entry.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s]+)((?:\s+--hash=sha256:[0-9a-f]{64})+)", entry)
        require(match is not None, "NATIVE_DEPENDENCY_LOCK_INVALID")
        name, version, hashes = match.groups()
        key = canonicalize_name(name)
        require(key not in pins, "NATIVE_DEPENDENCY_LOCK_DUPLICATE")
        pins[key] = (version, set(re.findall(r"sha256:([0-9a-f]{64})", hashes)))
    require(pins and sys.version_info[:2] == (3, 11), "NATIVE_DEPENDENCY_BASELINE_INVALID")
    selected = {}
    for wheel in sorted(Path(wheelhouse).iterdir()):
        require(wheel.is_file() and not wheel.is_symlink() and wheel.suffix == ".whl", "NATIVE_WHEEL_INVALID")
        name, version, _, _ = parse_wheel_filename(wheel.name)
        with wheel.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        require(name in pins and name not in selected and str(version) == pins[name][0]
                and digest in pins[name][1] and metadata.version(name) == pins[name][0],
                "NATIVE_WHEEL_LOCK_MISMATCH")
        selected[name] = {"filename": wheel.name, "version": str(version), "sha256": digest}
    require(selected.keys() == pins.keys(), "NATIVE_WHEEL_CLOSURE_INCOMPLETE")
    toolchain = {}
    for package in ("gcc", "openssl", "libssl-dev", "libasan8", "libubsan1", "liblsan0", "util-linux", "iproute2"):
        version = subprocess.check_output(
            ["/usr/bin/dpkg-query", "--show", "--showformat=${db:Status-Status} ${Version}", package],
            text=True, timeout=5,
        )
        state, _, revision = version.partition(" ")
        require(state == "installed" and bool(revision), "NATIVE_TOOLCHAIN_METADATA_UNAVAILABLE")
        toolchain[package] = revision
    with Path("/usr/bin/openssl").open("rb") as stream:
        openssl_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    emit({"result": "PASS", "lock_sha256": hashlib.sha256(raw).hexdigest(),
          "python": sys.version.split()[0], "wheels": selected,
          "toolchain_package_versions": toolchain, "openssl_sha256": openssl_sha256})


def unit_cases(receipt):
    suite = unittest.defaultTestLoader.loadTestsFromNames(UNIT_MODULES)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    success = expected > 0 and result.testsRun == expected and result.wasSuccessful() and not result.skipped
    Path(receipt).write_text(json.dumps({
        "result": "PASS" if success else "FAIL", "modules": UNIT_MODULES,
        "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "skipped": len(result.skipped),
    }) + "\n")
    raise SystemExit(0 if success else 1)


def export_cases(junit, pytest_exit):
    cases = {}
    if Path(junit).is_file():
        for case in ET.parse(junit).iter("testcase"):
            name = case.attrib["name"]
            require(name not in cases, "NATIVE_EXPORT_TEST_DUPLICATE")
            cases[name] = next((key.upper() for key in ("failure", "error", "skipped")
                                if case.find(key) is not None), "PASS")
    success = (pytest_exit == "0" and set(cases) == EXPORT_CASES
               and all(value == "PASS" for value in cases.values()))
    emit({"result": "PASS" if success else "FAIL", "pytest_exit": int(pytest_exit),
          "cases": {name: cases.get(name, "NOT_RUN") for name in sorted(EXPORT_CASES)}})
    raise SystemExit(0 if success else 1)


if __name__ == "__main__":
    operations = {"isolation": lambda *host: isolation(host), "dependencies": dependencies,
                  "unit": unit_cases, "export": export_cases}
    operations[sys.argv[1]](*sys.argv[2:])
