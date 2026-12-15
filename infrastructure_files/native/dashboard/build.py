# build.py|infrastructure_files/native/dashboard/build.py|rev 3.0.0

"""Build the pinned Dashboard export with integrity-checked npm dependencies."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
DONOR = "0c64760c60ceeea7320c824728519a5e1750dfcc"
DONOR_TREE = "e6c18a1fe5246014b6298c667ebe45f4e8737be6"
NODE = "v24.24.0"
NPM = "11.21.3"
NEXT = "16.5.1"
NEXT_INTEGRITY = "sha512-xGxfPz9+YECp/Cc9ayKaIYvAJ9QvsHIcI3EI2dffX0f4XRN6JJTOGuys7zZVvQPfYCC5turaww9qfpUjrhGCHw=="
LOCK_SHA = "ba62a48404ec1c3853d8b46f8fb983913148345a7b18335525566e877f71ddb8"
GO_WASM_RUNTIME_SHA = "0c949f4996f9a89698e4b5c586de32249c3b69b7baadb64d220073cc04acba14"
ASSETS = {
    "netbird.wasm": "51175876cee031ab9714f98d0d483fa0000ff99df723a9fc36373a3f1a4a90aa",
    "ironrdp-pkg/ironrdp_web.d.ts": "a7818512bb18bd5cc3f237d616e6a203742c7152a60aaffca336b8f12dc67678",
    "ironrdp-pkg/ironrdp_web.js": "d325a35d6c86d7a83f0ca48079898323ec03d96c6f93ba2f824317476bcda207",
    "ironrdp-pkg/ironrdp_web_bg.wasm": "7f83df3fdd07985e90e74f932aa9a0ad4fa3debb07d36b3430004f1b2c20ae33",
    "ironrdp-pkg/ironrdp_web_bg.wasm.d.ts": "df61fad9d7c70c9b4f850be687efb699f10676da3b6dd989e384985c8d387fa1",
}
IRONRDP_NOTICES = {
    "LICENSE-APACHE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
    "LICENSE-MIT": "23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3",
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked_input(root, name, expected):
    path = (root / name).resolve()
    if not path.is_relative_to(root) or digest(path) != expected:
        raise ValueError(f"unexpected Dashboard file checksum ({name})")
    return path


def materialize_source(source, work):
    tree = subprocess.check_output(["git", "-C", str(source), "rev-parse", f"{DONOR}^{{tree}}"], text=True).strip()
    if tree != DONOR_TREE:
        raise ValueError("unexpected Dashboard donor tree")
    with subprocess.Popen(["git", "-C", str(source), "archive", "--format=tar", DONOR], stdout=subprocess.PIPE) as git:
        with tarfile.open(fileobj=git.stdout, mode="r|") as archive:
            archive.extractall(work, filter="data")
        if git.wait() != 0:
            raise ValueError("could not export the pinned Dashboard donor")
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", str(HERE / "upstream.patch")],
                   cwd=work, check=True, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(work.parent)))
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", str(HERE / "mcp-admin.patch")],
                   cwd=work, check=True, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(work.parent)))
    shutil.copyfile(HERE / "MCPAdmin.tsx", work / "src/modules/settings/MCPAdmin.tsx")
    package = json.loads((work / "package.json").read_text(encoding="utf-8"))
    lock = json.loads(checked_input(work, "package-lock.json", LOCK_SHA).read_text(encoding="utf-8"))
    entry = lock["packages"]["node_modules/next"]
    if (package["dependencies"]["next"] != NEXT or lock["packages"][""]["dependencies"]["next"] != NEXT
            or entry["version"] != NEXT or entry["integrity"] != NEXT_INTEGRITY
            or entry["resolved"] != f"https://registry.npmjs.org/next/-/next-{NEXT}.tgz"):
        raise ValueError("Dashboard Next.js lock disagrees with the npm registry pin")
    checked_input(work, "public/wasm_exec.js", GO_WASM_RUNTIME_SHA)
    # Exclude retired features from the build graph, exported files and routes.
    # Keep the exact old asset identities for provenance only. No remote
    # desktop or browser peer may inherit an interactive Dashboard session.
    for name in (
        "src/app/(remote-access)", "src/modules/remote-access", "src/modules/mcp",
        "src/app/(dashboard)/reverse-proxy", "src/app/setup", "src/app/invite",
        "src/app/install",
    ):
        shutil.rmtree(work / name)
    for name in (
        "src/auth/OIDCError.tsx", "src/auth/SessionLost.tsx", "src/auth/OIDCProvider.tsx",
        "src/auth/SecureProvider.tsx", "src/contexts/InstanceSetupProvider.tsx",
        "src/modules/settings/MCPTab.tsx", "src/app/(dashboard)/settings/Settings.stories.tsx",
        "src/app/PublicPages.stories.tsx", "public/wasm_exec.js",
        "public/OidcTrustedDomains.js.tmpl", "public/local/OidcTrustedDomains.js",
    ):
        (work / name).unlink()


def build(args, work):
    materialize_source(args.source, work)
    accepted_cpus = sorted(os.sched_getaffinity(0))[:args.jobs]
    os.sched_setaffinity(0, accepted_cpus)
    environment = dict(os.environ, PATH=f"{args.node_bin}:{os.environ['PATH']}", NEXT_TELEMETRY_DISABLED="1", NODE_OPTIONS="--max-old-space-size=2304",
                       RAYON_NUM_THREADS="2", UV_THREADPOOL_SIZE="2")
    node, npm = args.node_bin / "node", args.node_bin / "npm"
    for executable, expected in ((node, NODE), (npm, NPM)):
        observed = subprocess.check_output([str(executable), "--version"], text=True, env=environment).strip()
        if observed != expected:
            raise ValueError(f"unexpected Dashboard build tool version ({executable.name})")
    if args.session_module:
        # Emit a guest-only JavaScript contract fixture from this exact
        # patched source without executing the module on the build host.
        compiler = ("const fs=require('node:fs');"
                    "const {stripTypeScriptTypes}=require('node:module');"
                    "process.stdout.write(stripTypeScriptTypes(fs.readFileSync('src/auth/portal.ts','utf8')))")
        with args.session_module.open("xb") as stream:
            subprocess.run([str(args.node_bin / "node"), "-e", compiler],
                           cwd=work, stdout=stream, check=True)
    subprocess.run([str(npm), "ci", "--prefer-offline", "--ignore-scripts", "--no-fund", "--no-audit"],
                   cwd=work, env=environment, check=True)
    if args.admin_fixture:
        # Compile the component for an isolated test harness. Never copy
        # test code or test-only authentication into the deployed site.
        shutil.copyfile(HERE / "admin_test.tsx", work / "admin_test.tsx")
        compiler = work / "node_modules/@esbuild/linux-x64/bin/esbuild"
        with args.admin_fixture.open("xb") as stream:
            subprocess.run([str(compiler), "admin_test.tsx", "--bundle", "--minify",
                            "--alias:@/auth/Session=./admin_test.tsx"], cwd=work, env=environment,
                           stdout=stream, check=True)
        (work / "admin_test.tsx").unlink()
    subprocess.run([str(npm), "run", "build"], cwd=work, env=environment, check=True)
    checked_input(work, "package-lock.json", LOCK_SHA)
    out = work / "out"
    for asset in out.rglob("*"):
        if asset.is_file() and (asset.suffix == ".wasm" or
                                asset.name.lower().startswith(("oidc", "wasm_exec", "serviceworker"))):
            raise ValueError("unexpected legacy Dashboard asset")
    for document in out.rglob("*.html"):
        html = document.read_text(encoding="utf-8")
        if 'src="/netbird-runtime-config.js"' not in html or '<script integrity="sha384-' not in html:
            raise ValueError("Dashboard export is missing script protection")
    notices = out / "licenses"
    notices.mkdir(exist_ok=True)
    with (notices / "THIRD-PARTY-LICENSES.txt").open("wb") as stream:
        subprocess.run([str(node), "docker/third-party-licenses.mjs"], cwd=work, env=environment,
                       stdout=stream, check=True)
    for name in ("LICENSE", "AUTHORS"):
        shutil.copyfile(work / name, notices / f"Dashboard-{name}")
    shutil.copyfile(work / "package-lock.json", notices / "dashboard-package-lock.json")
    (notices / "versions.json").write_text(json.dumps({
        "dashboardCommit": DONOR,
        "dashboardTree": DONOR_TREE,
        "next": NEXT,
        "node": NODE,
        "npm": NPM,
        "npmLockSHA256": LOCK_SHA,
        "mcpAdminPatchSHA256": digest(HERE / "mcp-admin.patch"),
        "mcpAdminSourceSHA256": digest(HERE / "MCPAdmin.tsx"),
        "dashboardPatchSHA256": digest(HERE / "upstream.patch"),
        "excludedAssetsSHA256": {**ASSETS, "wasm_exec.js": GO_WASM_RUNTIME_SHA,
                                  **{"ironrdp-notices/" + k: v for k, v in IRONRDP_NOTICES.items()}},
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # Publish to a new directory so a failed build cannot replace a live export.
    with tempfile.TemporaryDirectory(prefix=".dashboard-export-", dir=args.output.parent) as directory:
        candidate = Path(directory) / "out"
        shutil.copytree(out, candidate)
        candidate.rename(args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("source", "node-bin", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--session-module", type=Path, help="new .mjs file for guest tests, outside the export")
    parser.add_argument("--admin-fixture", type=Path, help="new guest-only JS fixture outside the export")
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=2)
    args = parser.parse_args()
    for field, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, field, value.resolve())
    if args.output.exists() or not args.output.parent.is_dir():
        parser.error("dashboard output must be a new directory inside an existing parent")
    try:
        with tempfile.TemporaryDirectory(prefix=".dashboard-build-", dir=args.output.parent) as directory:
            build(args, Path(directory))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Dashboard build failed: {exc}\n")


if __name__ == "__main__":
    main()
