#!/usr/bin/env python3
"""Select the required CI jobs affected by the exact GitHub checkout."""

import json
import os
from pathlib import Path
import re
import subprocess

TARGETS = ('android', 'apple', 'workspace', 'cli', 'wireguard')
SHARED = ('crates/', 'third_party/', 'fixtures/', '.cargo/')
SHARED_FILES = {
    'Cargo.toml', 'Cargo.lock', 'rust-toolchain', 'rust-toolchain.toml',
    '.gitmodules', '.gitattributes', 'LICENSE-APACHE', 'LICENSE-MIT',
    '.github/workflows/ci-scope.yml', '.github/scripts/ci_scope.py',
}


def targets(paths):
    affected = set()
    for path in paths:
        if path in SHARED_FILES or path.startswith(SHARED):
            return set(TARGETS)
        if path.startswith(('bins/cn/', 'tools/tail-control/')):
            affected.update(('workspace', 'cli', 'wireguard'))
        elif path.startswith(('apps/android/', '.github/scripts/android_')) or path == '.github/workflows/android.yml':
            affected.add('android')
        elif path.startswith('apps/apple/') or path in {
            '.github/scripts/app-window.swift', '.github/scripts/asc_provision.py',
            '.github/workflows/apple-distribution.yml',
        }:
            affected.add('apple')
        elif path == '.github/workflows/cn-ir.yml':
            affected.update(('workspace', 'apple'))
        elif path == '.github/workflows/desktop-cli.yml' or (
            path.startswith('.github/scripts/') and (
                (path.endswith('_peer.py') and path != '.github/scripts/awg_peer.py')
                or path.startswith('.github/scripts/mieru_peer/')
                or path.rsplit('/', 1)[-1] in {'ssh_proxy.py', 'tui_pty_test.py', 'controlled_tail_helper.py'}
            )
        ):
            affected.add('cli')
        if path == '.github/workflows/wireguard-interop.yml' or path.startswith('.github/scripts/') and (
            path.rsplit('/', 1)[-1] in {
                'awg_interop.sh', 'awg_peer.py', 'direct_scope_netns.py',
                'tail_kernel_cli.py', 'wg_proxy.py', 'controlled_tail_helper.py',
            }
        ):
            affected.add('wireguard')
    return affected


def git(*args):
    return subprocess.check_output(['git', *args])


def changed_paths(event, payload, head):
    if not re.fullmatch(r'[0-9a-f]{40}', head) or git('rev-parse', 'HEAD').strip().decode() != head:
        raise ValueError('unexpected checkout SHA')
    if event == 'pull_request':
        # GitHub tests a merge commit; its first parent is the exact base used for the build.
        base = payload['pull_request']['base']['sha']
        if git('rev-parse', 'HEAD^1').strip().decode() != base:
            raise ValueError('PR checkout does not match the event base')
    elif event == 'push':
        base = payload['before']
    else:
        raise ValueError('unsupported event')
    if not re.fullmatch(r'[0-9a-f]{40}', base) or not base.strip('0'):
        raise ValueError('missing diff base')
    paths = git('diff', '--name-only', '--no-renames', '-z', base, head, '--')
    return [os.fsdecode(path) for path in paths.split(b'\0') if path]


def main():
    event = os.environ['GITHUB_EVENT_NAME']
    if event == 'workflow_dispatch':
        selected = set(TARGETS)
    else:
        try:
            payload = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
            selected = targets(changed_paths(event, payload, os.environ['GITHUB_SHA']))
        except (KeyError, OSError, ValueError, subprocess.CalledProcessError):
            print('::warning::Could not determine the changed files; running required CI jobs')
            selected = set(TARGETS)
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        for name in TARGETS:
            print(f'{name}={str(name in selected).lower()}', file=output)
    print('Affected required CI:', ', '.join(sorted(selected)) or 'none')


if __name__ == '__main__':
    main()
