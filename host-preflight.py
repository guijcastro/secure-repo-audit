#!/usr/bin/env python3
"""Optional custody preflight, not a sandbox or attestation.
Linux DAC checks are available; other environments require external permission verification.
Run as the unprivileged custodian, not as the agent. No target access or mutations.
"""
import argparse
import os
import pathlib
import stat
import sys


def check_entry(path, custodian_uid):
    st = path.lstat()
    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
        return 'not a regular file or directory'
    if st.st_uid not in (0, custodian_uid):
        return 'not owned by custodian or root'
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return 'group/other write permission'
    # Fail closed on extended POSIX ACLs rather than attempting to interpret them.
    if any(x in ('system.posix_acl_access', 'system.posix_acl_default')
           for x in os.listxattr(path, follow_symlinks=False)):
        return 'extended ACL requires external review'
    if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
        return 'hard link requires external review'
    return None


def check_tree(root, custodian_uid):
    if not root.is_absolute() or '..' in root.parts or not root.is_dir():
        return ['root must be an existing absolute directory without traversal']
    errors = []
    for entry in (root, *root.parents):
        reason = check_entry(entry, custodian_uid)
        if reason:
            errors.append(f'{entry}: {reason}')
    if errors:
        return errors
    def walk_error(exc):
        raise exc
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        for name in dirs + files:
            entry = pathlib.Path(directory) / name
            reason = check_entry(entry, custodian_uid)
            if reason:
                errors.append(f'{entry}: {reason}')
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', required=True, type=pathlib.Path)
    parser.add_argument('--custody', required=True, type=pathlib.Path)
    parser.add_argument('--agent-uid', type=int, help='Agent UID for optional Linux DAC checks')
    args = parser.parse_args()
    if sys.platform != 'linux' or args.agent_uid is None:
        print('EXTERNAL VERIFICATION REQUIRED: verify effective custody permissions using trusted host controls; see HOST-CUSTODY.md. This optional helper does not block authorized static analysis.', file=sys.stderr)
        return 2
    uid = os.geteuid()
    if uid == 0 or args.agent_uid <= 0 or args.agent_uid == uid:
        print('BLOCKED: custodian and agent must be distinct unprivileged UIDs.', file=sys.stderr)
        return 1
    try:
        package, custody = args.package, args.custody
        if package.resolve().is_relative_to(custody.resolve()) or custody.resolve().is_relative_to(package.resolve()):
            print('BLOCKED: package and custody trees must be disjoint.', file=sys.stderr)
            return 1
        errors = check_tree(package, uid) + check_tree(custody, uid)
        if errors:
            for error in errors[:100]:
                print('BLOCKED:', error, file=sys.stderr)
            return 1
        print('DAC PRECHECK PASSED: owner/mode/ACL/link checks only; verify actual agent restrictions externally.')
        return 0
    except OSError as exc:
        print('UNAVAILABLE:', type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
