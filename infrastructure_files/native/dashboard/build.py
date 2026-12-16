# build.py|infrastructure_files/native/dashboard/build.py|rev 4.1.0

"""Build the pinned Dashboard export with integrity-checked npm dependencies."""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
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
LOCK_SHA = "902991f0b1e7dbd6b2fd8452dc32accbfc94a0a4d1014aa7836f06e145d81afa"
GO_WASM_RUNTIME_SHA = "0c949f4996f9a89698e4b5c586de32249c3b69b7baadb64d220073cc04acba14"
ASSETS = {
    "netbranch.wasm": "51175876cee031ab9714f98d0d483fa0000ff99df723a9fc36373a3f1a4a90aa",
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


def rebrand(work):
    # Keep the immutable upstream tree and all license material intact.
    # Apply the same mapping to paths and text before the reviewed patches.
    def rename(value):
        for before, after in (("Net"+"Bird", "NetBranch"), ("Net"+"bird", "Netbranch"),
                              ("net"+"Bird", "netBranch"), ("net"+"bird", "netbranch"),
                              ("NET"+"BIRD", "NETBRANCH")):
            value = value.replace(before, after)
        return value

    for directory in sorted(work.iterdir()):
        if directory.name in {".git", "node_modules", "LICENSE", "AUTHORS", "README.md"}:
            continue
        entries = [directory, *directory.rglob("*")] if directory.is_dir() else [directory]
        for entry in sorted(entries, key=lambda p: -len(p.parts)):
            if entry.is_symlink() or entry.name.startswith(("LICENSE", "NOTICE", "README.md")):
                continue
            if entry.is_file() and entry.suffix in {".js", ".jsx", ".ts", ".tsx", ".json", ".css", ".mjs",
                                                    ".cjs", ".html", ".tmpl", ".svg", ".scss", ".md"}:
                text = entry.read_text(encoding="utf-8")
                changed = rename(text)
                if changed != text:
                    entry.write_text(changed, encoding="utf-8")
            new = entry.with_name(rename(entry.name))
            if new != entry:
                if new.exists():
                    raise ValueError("Dashboard source path collision")
                entry.rename(new)


def local_enrollment(work):
    """Remove the hosted install flow and any inferred vendor destinations."""
    src = work / "src"
    setup = src / "modules/setup-netbranch-modal"
    if not (setup / "SetupModal.tsx").is_file():
        raise ValueError("missing peer setup entry point")
    shutil.rmtree(setup)
    setup.mkdir()
    shutil.copyfile(HERE / "NativeEnrollment.tsx", setup / "SetupModal.tsx")
    clusters = src / "modules/reverse-proxy/clusters"
    (clusters / "ClusterCloudDeploy.tsx").unlink()
    (clusters / "ClustersModal.tsx").write_text(
        'export { ClustersModal } from "@/modules/setup-netbranch-modal/SetupModal";\n',
        encoding="utf-8")
    docs = "https://github.com/bitwisexornot/netbranch/blob/main/"
    for file in src.rglob("*"):
        if file.suffix not in (".ts", ".tsx", ".js", ".jsx") or not file.is_file():
            continue
        old = file.read_text(encoding="utf-8")
        text = old.replace("https://docs.netbranch.io/how-to/browser-client#ssh-connection",
                            docs + "docs/Host_Access.md")
        # Static documentation links belong to this fork. All other substituted
        # cloud endpoints are inert, including dynamic URL templates.
        text = re.sub(r'https://docs[.]netbranch[.]io(?:/[a-zA-Z0-9_.#/-]*)?(?=["\'])',
                      docs + "README.md", text)
        text = re.sub(r'\bnetbranch[.](?:io|cloud|app)\b', "netbranch.invalid", text)
        if text != old:
            file.write_text(text, encoding="utf-8")


def build_browser_peer(work, jobs):
    root = HERE.parents[2]
    go = shutil.which("go")
    if not go or subprocess.check_output([go, "env", "GOVERSION"], cwd=root, text=True).strip() != "go1.26.10":
        raise ValueError("Dashboard peer requires Go 1.26.10")
    go_root = Path(subprocess.check_output([go, "env", "GOROOT"], cwd=root, text=True).strip())
    runtime = checked_input(go_root, "lib/wasm/wasm_exec.js", GO_WASM_RUNTIME_SHA)
    shutil.copyfile(runtime, work / "public/wasm_exec.js")
    client = work / "public/netbranch.wasm"
    subprocess.run([go, "build", "-mod=readonly", "-p", str(jobs), "-trimpath", "-buildvcs=false",
                    "-ldflags=-s -w", "-o", str(client), "./client/wasm/cmd"], cwd=root,
                   env=dict(os.environ, GOOS="js", GOARCH="wasm", CGO_ENABLED="0"), check=True)

    def integrity(path):
        with path.open("rb") as stream:
            return "sha384-" + base64.b64encode(hashlib.file_digest(stream, "sha384").digest()).decode()
    (work / "src/modules/remote-access/hostIntegrity.ts").write_text(
        f'export const wasmIntegrity = "{integrity(client)}";\n'
        f'export const runtimeIntegrity = "{integrity(runtime)}";\n', encoding="utf-8")
    return {"netbranch.wasm": digest(client), "wasm_exec.js": GO_WASM_RUNTIME_SHA}


def materialize_source(source, work):
    tree = subprocess.check_output(["git", "-C", str(source), "rev-parse", f"{DONOR}^{{tree}}"], text=True).strip()
    if tree != DONOR_TREE:
        raise ValueError("unexpected Dashboard donor tree")
    with subprocess.Popen(["git", "-C", str(source), "archive", "--format=tar", DONOR], stdout=subprocess.PIPE) as git:
        with tarfile.open(fileobj=git.stdout, mode="r|") as archive:
            archive.extractall(work, filter="data")
        if git.wait() != 0:
            raise ValueError("could not export the pinned Dashboard donor")
    rebrand(work)
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", str(HERE / "upstream.patch")],
                   cwd=work, check=True, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(work.parent)))
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", str(HERE / "mcp-admin.patch")],
                   cwd=work, check=True, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(work.parent)))
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", str(HERE / "host-access.patch")],
                   cwd=work, check=True, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(work.parent)))
    subprocess.run(["git", "apply", "--unidiff-zero", "--whitespace=error", str(HERE / "native-enrollment.patch")],
                   cwd=work, check=True, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(work.parent)))
    local_enrollment(work)
    shutil.copyfile(HERE / "MCPAdmin.tsx", work / "src/modules/settings/MCPAdmin.tsx")
    shutil.copyfile(HERE / "HostRuntime.ts", work / "src/modules/remote-access/HostRuntime.ts")
    package = json.loads((work / "package.json").read_text(encoding="utf-8"))
    lock = json.loads(checked_input(work, "package-lock.json", LOCK_SHA).read_text(encoding="utf-8"))
    entry = lock["packages"]["node_modules/next"]
    if (package["dependencies"]["next"] != NEXT or lock["packages"][""]["dependencies"]["next"] != NEXT
            or entry["version"] != NEXT or entry["integrity"] != NEXT_INTEGRITY
            or entry["resolved"] != f"https://registry.npmjs.org/next/-/next-{NEXT}.tgz"):
        raise ValueError("Dashboard Next.js lock disagrees with the npm registry pin")
    checked_input(work, "public/wasm_exec.js", GO_WASM_RUNTIME_SHA)
    # Exclude retired features from the build graph, exported files and routes.
    # Never ship donor WebAssembly or the RDP bridge.
    for name in (
        "src/app/(remote-access)/peer/rdp", "src/modules/remote-access/rdp", "src/modules/mcp",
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
    # Parse the exact bytes once, using the same parser as the edge service.
    spec = importlib.util.spec_from_file_location("dashboard_serve", HERE / "serve.py")
    serve = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(serve)
    _, _, _, binding = serve.read_browser_settings(args.public_config)
    materialize_source(args.source, work)
    accepted_cpus = sorted(os.sched_getaffinity(0))[:args.jobs]
    os.sched_setaffinity(0, accepted_cpus)
    peer_assets = build_browser_peer(work, args.jobs)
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
                    "for(const path of ['src/auth/portal.ts','src/modules/remote-access/HostRuntime.ts'])"
                    "process.stdout.write(stripTypeScriptTypes(fs.readFileSync(path,'utf8'))+'\\n')")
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
        if asset.relative_to(out).as_posix() in peer_assets:
            continue
        if asset.is_file() and (asset.suffix == ".wasm" or
                                asset.name.lower().startswith(("oidc", "wasm_exec", "serviceworker"))):
            raise ValueError("unexpected legacy Dashboard asset")
    for name, sha in peer_assets.items():
        checked_input(out, name, sha)
    for route in ("ssh", "vnc"):
        if not (out / f"peer/{route}.html").is_file() and not (out / f"peer/{route}/index.html").is_file():
            raise ValueError("missing Dashboard host page")
    for document in out.rglob("*.html"):
        html = document.read_text(encoding="utf-8")
        if 'src="/netbranch-runtime-config.js"' not in html or '<script integrity="sha384-' not in html:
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
        "hostAccessPatchSHA256": digest(HERE / "host-access.patch"),
        "hostRuntimeSHA256": digest(HERE / "HostRuntime.ts"),
        "nativeEnrollmentPatchSHA256": digest(HERE / "native-enrollment.patch"),
        "nativeEnrollmentSHA256": digest(HERE / "NativeEnrollment.tsx"),
        "browserConfig": binding,
        "browserPeerSHA256": peer_assets,
        "excludedAssetsSHA256": {**ASSETS,
                                  **{"ironrdp-notices/" + k: v for k, v in IRONRDP_NOTICES.items()}},
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # Publish to a new directory so a failed build cannot replace a live export.
    with tempfile.TemporaryDirectory(prefix=".dashboard-export-", dir=args.output.parent) as directory:
        candidate = Path(directory) / "out"
        shutil.copytree(out, candidate)
        candidate.rename(args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("source", "node-bin", "output", "public-config"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--session-module", type=Path, help="new .mjs file for guest tests, outside the export")
    parser.add_argument("--admin-fixture", type=Path, help="new guest-only JS fixture outside the export")
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=2)
    args = parser.parse_args()
    for field, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, field, value.absolute() if field == "public_config" else value.resolve())
    if args.output.exists() or not args.output.parent.is_dir():
        parser.error("dashboard output must be a new directory inside an existing parent")
    try:
        with tempfile.TemporaryDirectory(prefix=".dashboard-build-", dir=args.output.parent) as directory:
            build(args, Path(directory))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Dashboard build failed: {exc}\n")


if __name__ == "__main__":
    main()
