"""Validate immutable CI evidence and publish a GitHub test pre-release."""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from zipfile import ZipFile


MAC = "ClashNext-macOS.dmg"
IOS = "ClashNext-iOS.ipa"
APK = "clashnext-android-debug.apk"
LINUX = "clashnext-linux-x86_64.tar.gz"
HARMONY = "ClashNext-HarmonyOS-debug.hap"
DETACHED = ("SHA256SUMS", "SHA256SUMS.sig", "signer.pem")
WINDOWS_SIG = ("SHA256.json", "SHA256.p7s", "signer.cer")
WIN_ASSET = "ClashNext-Windows-x64-CI.zip"
LINUX_ASSET = "ClashNext-Linux-x86_64-CI.zip"
ASSETS = (MAC, IOS, APK, WIN_ASSET, LINUX_ASSET, HARMONY)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def api(endpoint, *, pages=False, method="GET", payload=None):
    command = ["gh", "api", "--method", method, endpoint]
    if pages:
        command += ["--paginate", "--slurp"]
    if payload is not None:
        command += ["--input", "-"]
    result = subprocess.check_output(command, input=json.dumps(payload).encode() if payload is not None else None)
    return json.loads(result)


def items(endpoint, key=None):
    return [entry for page in api(endpoint, pages=True) for entry in (page[key] if key else page)]


class Publication:
    def __init__(self):
        self.repo = f"repos/{os.environ['GITHUB_REPOSITORY']}"
        self.repo_id = int(os.environ["GITHUB_REPOSITORY_ID"])
        self.commit = os.environ["RELEASE_COMMIT"]
        self.tag = os.environ["RELEASE_TAG"]
        self.mac_run_id = os.environ["MAC_RUN_ID"]
        self.ios_run_id = os.environ["IOS_RUN_ID"]
        self.harmony_run_id = os.environ["HARMONY_RUN_ID"]
        require(os.environ["GITHUB_REF"] == "refs/heads/main", "Dispatch the publisher on main")
        require(re.fullmatch(r"[0-9a-f]{40}", self.commit), "Use a full lowercase commit SHA")
        require(re.fullmatch(r"(?:test-)?v[0-9][A-Za-z0-9._-]{0,77}", self.tag), "Use a test-v* or v* tag")
        subprocess.run(["git", "check-ref-format", f"refs/tags/{self.tag}"], check=True)
        for run_id in (self.mac_run_id, self.ios_run_id, self.harmony_run_id):
            require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id), "Use numeric distribution workflow run IDs")
        self.tag_push = self.tag.startswith("v")

    def check_tag(self):
        """Find the exact ref and peel annotated tags before checking the target."""
        refs = api(f"{self.repo}/git/matching-refs/tags/{self.tag}")
        ref = next((r for r in refs if r["ref"] == f"refs/tags/{self.tag}"), None)
        if ref is None:
            require(not self.tag_push, "A v* tag must already exist so its Apple push run can be reused")
            return False
        target = ref["object"]
        for _ in range(8):
            if target["type"] != "tag":
                break
            target = api(f"{self.repo}/git/tags/{target['sha']}")["object"]
        require(target["type"] == "commit" and target["sha"] == self.commit, "Tag points at another object or commit")
        return True

    def check_release(self, draft_id=None):
        releases = items(f"{self.repo}/releases?per_page=100")
        require(not any(r["tag_name"].casefold() == self.tag.casefold() and r["id"] != draft_id for r in releases),
                "A release or draft already uses this tag. Review it before retrying.")

    def check_run(self, run, event, branch):
        require(run["head_sha"] == self.commit and (run.get("head_repository") or {}).get("id") == self.repo_id
                and run["repository"]["id"] == self.repo_id and run["event"] == event and run["head_branch"] == branch,
                f"Workflow run {run['id']} does not match the selected commit, repository, event and ref")
        require(run["status"] == "completed" and run["conclusion"] == "success", f"Workflow run {run['id']} did not succeed")
        return run

    def main_run(self, workflow):
        query = f"branch=main&head_sha={self.commit}&per_page=100"
        runs = [run for run in items(f"{self.repo}/actions/workflows/{workflow}/runs?{query}", "workflow_runs")
                if run["event"] in {"push", "workflow_dispatch"}]
        require(runs, f"Missing main build for {workflow} at {self.commit}; dispatch it on this main SHA")
        run = max(runs, key=lambda run: run["run_number"])
        return self.check_run(run, run["event"], "main")

    def distribution_run(self, run_id, workflow_name):
        run = api(f"{self.repo}/actions/runs/{run_id}")
        workflow = api(f"{self.repo}/actions/workflows/{workflow_name}")
        require(run["workflow_id"] == workflow["id"], f"Run {run_id} is not from {workflow_name}")
        if workflow_name == "apple-distribution.yml" and self.tag_push and run["event"] == "push":
            return self.check_run(run, "push", self.tag)
        return self.check_run(run, "workflow_dispatch", "main")

    def artifact(self, run, job_name, name, files, destination):
        base = f"{self.repo}/actions/runs/{run['id']}"
        # Walk attempts so a successful job survives a rerun of a different job.
        for attempt in range(run["run_attempt"], 0, -1):
            jobs = items(f"{base}/attempts/{attempt}/jobs?per_page=100", "jobs")
            candidates = [job for job in jobs if job["name"] == job_name]
            if candidates:
                break
        else:
            raise SystemExit(f"Missing job {job_name} in run {run['id']}")
        require(len(candidates) == 1, f"Ambiguous job {job_name} in run {run['id']}")
        job = candidates[0]
        require(job["head_sha"] == self.commit and job["conclusion"] == "success", f"Job {job_name} did not succeed at {self.commit}")
        name = name.format(attempt=attempt)
        start, end = (datetime.fromisoformat(job[key]) for key in ("started_at", "completed_at"))
        # Only accept artifacts uploaded during the selected job execution.
        artifacts = [a for a in items(f"{base}/artifacts?per_page=100", "artifacts")
                     if a["name"] == name and not a["expired"] and start <= datetime.fromisoformat(a["created_at"]) <= end]
        require(len(artifacts) == 1, f"Missing, expired or ambiguous artifact {name} from successful job {job_name}")
        artifact = artifacts[0]
        destination.mkdir()
        archive_path = destination / "artifact.zip"
        with archive_path.open("wb") as stream:
            subprocess.run(["gh", "api", f"{self.repo}/actions/artifacts/{artifact['id']}/zip"], stdout=stream, check=True)
        require(artifact.get("digest") == f"sha256:{sha256(archive_path)}", f"Artifact archive digest mismatch for {name}")
        with ZipFile(archive_path) as archive:
            entries = archive.infolist()
            require(sorted(entry.filename for entry in entries) == sorted(files), f"Unexpected files in {name}")
            for entry in entries:
                kind = stat.S_IFMT(entry.external_attr >> 16)
                require(kind in (0, stat.S_IFREG) and entry.file_size > 0, f"Invalid file in {name}: {entry.filename}")
                with archive.open(entry) as source, (destination / entry.filename).open("xb") as output:
                    shutil.copyfileobj(source, output)
        archive_path.unlink()
        print(f"Validated archive {name} ({artifact['id']}) from run {run['id']}, job attempt {attempt}")
        return {"commit": self.commit, "run": str(run["id"]), "attempt": str(attempt)}

    def validate(self, stage):
        require(subprocess.run(["git", "merge-base", "--is-ancestor", self.commit, os.environ["GITHUB_SHA"]]).returncode == 0,
                "The selected commit must already be on main at dispatch")
        self.check_tag()
        self.check_release()
        mac = self.distribution_run(self.mac_run_id, "apple-distribution.yml")
        ios = self.distribution_run(self.ios_run_id, "apple-distribution.yml")
        harmony = self.distribution_run(self.harmony_run_id, "harmonyos-distribution.yml")
        android = self.main_run("android.yml")
        win = self.main_run("windows-client.yml")
        linux = self.main_run("linux-client.yml")
        win_name = f"ClashNext-win-x64-{self.commit}.zip"
        stage.mkdir()
        with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as work:
            mac_dir, ios_dir, receipt_dir, android_dir, win_dir, linux_dir, harmony_dir = (
                Path(work) / name for name in ("mac", "ios", "receipt", "android", "win", "linux", "harmony"))
            mac_receipt = self.artifact(mac, "macOS Direct Edition Notarized DMG", "clashnext-macos-dmg",
                                        (MAC, MAC + ".sha256", "dmg-proof.json"), mac_dir)
            ios_job = "iOS Store Edition Archive and TestFlight"
            ios_receipt = self.artifact(ios, ios_job, "clashnext-ios-ipa", (IOS, "SHA256SUMS"), ios_dir)
            upload_receipt = self.artifact(ios, ios_job, "clashnext-ios-testflight-proof-{attempt}",
                                           ("testflight-proof.json",), receipt_dir)
            require(upload_receipt == ios_receipt, "IPA and TestFlight proof are from separate attempts")
            verify_receipt(mac_dir / "dmg-proof.json", mac_receipt, mac_dir / MAC)
            verify_receipt(receipt_dir / "testflight-proof.json", ios_receipt, ios_dir / IOS)
            verify_hashes(mac_dir, (MAC,), MAC + ".sha256")
            verify_hashes(ios_dir, (IOS,))
            self.artifact(android, "Android debug import", "android-inspector",
                          (APK, "SHA256SUMS", "metrics-dark.png", "metrics-light.png",
                           "profile-dark.png", "profile-light.png"), android_dir)
            verify_hashes(android_dir, (APK,))
            self.artifact(win, "Windows / WinUI 3", f"windows-x64-signed-{self.commit}", (win_name, *WINDOWS_SIG), win_dir)
            verify_windows(win_dir, win_name, self.commit)
            self.artifact(linux, "Linux client / Rust 1.82", "clashnext-linux-x86_64", (LINUX, *DETACHED), linux_dir)
            verify_detached(linux_dir, LINUX)
            hap_receipt = self.artifact(harmony, "HarmonyOS Debug HAP", "clashnext-harmonyos-debug-hap",
                                        (HARMONY, "SHA256SUMS", "hap-proof.json"), harmony_dir)
            verify_receipt(harmony_dir / "hap-proof.json", hap_receipt, harmony_dir / HARMONY)
            verify_hashes(harmony_dir, (HARMONY,))
            for directory, asset in ((mac_dir, MAC), (ios_dir, IOS), (android_dir, APK), (harmony_dir, HARMONY)):
                shutil.move(directory / asset, stage / asset)
            bundle(stage / WIN_ASSET, win_dir, (win_name, *WINDOWS_SIG))
            bundle(stage / LINUX_ASSET, linux_dir, (LINUX, *DETACHED))
        (stage / "SHA256SUMS").write_text(hash_list(stage, ASSETS))
        runs = "\n".join(f"- {name} — {run['html_url']}" for name, run in (
            ("macOS notarization", mac), ("iOS TestFlight", ios), ("Android", android), ("Windows", win),
            ("Linux", linux), ("HarmonyOS", harmony)))
        (stage / "release-notes.md").write_text(
            f"Test build of `{self.commit}`.\n\n"
            "- macOS universal Direct Edition DMG with a Developer ID signature and stapled notarization.\n"
            "- iOS Store Edition IPA submitted to TestFlight. Apple processing and tester access are managed in App Store Connect.\n"
            "- Android debug APK. Windows and Linux bundles contain their original package and verifiable CI signatures.\n"
            "- HarmonyOS ARM64 HAP signed with the development provisioning profile.\n\n"
            f"Workflow evidence\n\n{runs}\n\nVerify the attached assets with `sha256sum -c SHA256SUMS`.\n")

    def publish(self, stage):
        expected = (*ASSETS, "SHA256SUMS")
        require({file.name for file in stage.iterdir()} == {*expected, "release-notes.md"}, "Unexpected staged files")
        require(all(file.is_file() and not file.is_symlink() and file.stat().st_size for file in stage.iterdir()),
                "Invalid staged file")
        verify_hashes(stage, ASSETS)
        notes = (stage / "release-notes.md").read_text()
        require(notes.startswith(f"Test build of `{self.commit}`.\n"), "Staged assets cite another commit")
        self.check_release()
        if not self.check_tag():
            api(f"{self.repo}/git/refs", method="POST", payload={"ref": f"refs/tags/{self.tag}", "sha": self.commit})
        require(self.check_tag(), "Tag was not created")
        draft = api(f"{self.repo}/releases", method="POST", payload={
            "tag_name": self.tag, "target_commitish": self.commit, "name": f"ClashNext {self.tag}",
            "body": notes, "draft": True, "prerelease": True, "make_latest": "false",
        })
        require(draft["draft"] and draft["prerelease"] and draft["tag_name"] == self.tag, "Unexpected draft response")
        print(f"Uploading validated assets to draft release {draft['id']}", flush=True)
        endpoint = f"{self.repo}/releases/{draft['id']}"
        for name in expected:
            subprocess.run(["gh", "api", "--method", "POST", f"https://uploads.github.com/{endpoint}/assets?name={name}",
                            "--header", "Content-Type: application/octet-stream", "--input", str(stage / name)],
                           stdout=subprocess.DEVNULL, check=True)
        assets = items(f"{endpoint}/assets?per_page=100")
        require(len(assets) == len(expected) and {a["name"]: (a["state"], a["digest"]) for a in assets} == {
            name: ("uploaded", f"sha256:{sha256(stage / name)}") for name in expected}, "Draft upload verification failed")
        self.check_release(draft["id"])
        require(self.check_tag(), "Tag disappeared before publication")
        release = api(endpoint, method="PATCH", payload={"draft": False, "prerelease": True, "make_latest": "false"})
        require(not release["draft"] and release["prerelease"] and release["tag_name"] == self.tag, "Unexpected release response")
        print(release["html_url"])


def verify_receipt(path, job, binary):
    require(json.loads(path.read_text()) == {**job, "sha256": sha256(binary)}, f"Invalid provenance or digest in {path.name}")


def hash_list(directory, names):
    return "".join(f"{sha256(directory / name)}  {name}\n" for name in names)


def verify_hashes(directory, names, manifest="SHA256SUMS"):
    require((directory / manifest).read_text() == hash_list(directory, names), f"Checksum mismatch for {names}")


def verify_windows(directory, package, commit):
    subprocess.run(["openssl", "x509", "-inform", "DER", "-in", "signer.cer", "-out", "signer.pem"], cwd=directory, check=True)
    subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "SHA256.p7s", "-content", "SHA256.json",
                    "-certfile", "signer.pem", "-nointern", "-noverify", "-out", os.devnull], cwd=directory, check=True)
    catalog = json.loads((directory / "SHA256.json").read_text())
    require(catalog["commit"] == commit and catalog["target"] == "win-x64" and catalog["package"] == package
            and catalog["sha256"] == sha256(directory / package), "Windows signed catalog does not match the package or commit")


def verify_detached(directory, package):
    with (directory / "pubkey.pem").open("wb") as output:
        subprocess.run(["openssl", "x509", "-in", "signer.pem", "-pubkey", "-noout"], cwd=directory, stdout=output, check=True)
    subprocess.run(["openssl", "dgst", "-sha256", "-verify", "pubkey.pem", "-signature", "SHA256SUMS.sig", "SHA256SUMS"],
                   cwd=directory, check=True)
    verify_hashes(directory, (package, "signer.pem"))


def bundle(path, directory, names):
    with ZipFile(path, "x") as output:
        for name in names:
            output.write(directory / name, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("validate", "publish"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    publication = Publication()
    if args.operation == "validate":
        publication.validate(args.directory)
    else:
        publication.publish(args.directory)


if __name__ == "__main__":
    main()
