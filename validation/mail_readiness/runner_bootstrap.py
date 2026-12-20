"""Fixed ephemeral-CI bootstrap. No application execution or product authority."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import subprocess
import sys
import tempfile
import time


BOOTSTRAP_REASONS = frozenset({
    'CI_OWNER_ID_INVALID','MAPPING_POLICY_INVALID','MAPPING_POLICY_AMBIGUOUS',
    'MAPPING_POLICY_FILE_UNSAFE','MAPPING_POLICY_CHANGED','MAPPING_POLICY_WRITE_FAILED',
    'MAPPING_POLICY_RESTORE_FAILED','EXPECTED_HEAD_REQUIRED','SOURCE_OWNER_BINDING_MISMATCH',
    'SOURCE_HEAD_MISMATCH','SOURCE_FILE_UNSAFE','SOURCE_BYTES_MISMATCH','BOOTSTRAP_ROOT_REQUIRED',
    'BOOTSTRAP_CALLER_MISMATCH','TEMPORARY_PATH_INVALID','TEMPORARY_OWNER_MISMATCH',
    'BOOTSTRAP_LOCK_UNSAFE','SUPPLEMENTARY_GROUPS_NOT_EMPTY','BOOTSTRAP_RESULT_INVALID',
    'MAPPING_ALREADY_PUBLISHED','MAPPING_NAMESPACE_MISMATCH','MAPPING_PROC_READ_INVALID',
    'MAPPING_SHORT_WRITE','MAPPING_CHILD_NOT_READY','GID_GUARD_DENIAL_NOT_PROVEN',
    'MAPPING_DEADLINE_EXPIRED','MAPPING_CLEANUP_UNVERIFIED',
    'GID_GUARD_FINAL_STATE_INVALID','GID_GUARD_MAP_STATE_INVALID','GID_GUARD_SETGROUPS_INVALID',
    'OFFLINE_MAIL_HEAD_INVALID','OFFLINE_MAIL_SOURCE_MODE_INVALID','OFFLINE_MAIL_SOURCE_SIZE_INVALID',
    'OFFLINE_MAIL_SOURCE_BINDING_MISMATCH',
        'RUNTIME_DEPENDENCY_ALREADY_IMPORTED',
        'RUNTIME_DEPENDENCY_BINDING_MISMATCH',
        'RUNTIME_DEPENDENCY_DOWNLOAD_FAILED',
        'RUNTIME_DEPENDENCY_FILE_CHANGED',
        'RUNTIME_DEPENDENCY_FILE_INVALID',
        'RUNTIME_DEPENDENCY_IMPORT_ORIGIN_INVALID',
        'RUNTIME_DEPENDENCY_MEMBER_INVALID',
        'RUNTIME_DEPENDENCY_METADATA_INVALID',
        'RUNTIME_DEPENDENCY_PATH_INVALID',
        'RUNTIME_DEPENDENCY_PREPARATION_CONTEXT_INVALID',
        'RUNTIME_DEPENDENCY_PROFILE_INVALID',
        'RUNTIME_DEPENDENCY_PROFILE_MISMATCH',
        'RUNTIME_DEPENDENCY_READONLY_UNPROVEN',
        'RUNTIME_DEPENDENCY_SIZE_INVALID',
        'RUNTIME_DEPENDENCY_TREE_INVALID',
        'RUNTIME_DEPENDENCY_VERSION_MISMATCH',
        'RUNTIME_DEPENDENCY_WHEEL_SET_INVALID',
        'RUNTIME_DEPENDENCY_WHEEL_UNTRUSTED'})


def safe_reason(error):
    return str(error) if type(error) is RuntimeError and str(error) in BOOTSTRAP_REASONS else 'BOOTSTRAP_ERROR'


def owner_id(value):
    if type(value) is not int or not 1 <= value <= 2147483647:
        raise RuntimeError('CI_OWNER_ID_INVALID')
    return value


def policy_extension(data, target):
    owner_id(target)
    if type(data) is not bytes or len(data) > 1048576:
        raise RuntimeError('MAPPING_POLICY_INVALID')
    try:
        text = data.decode('ascii')
    except UnicodeError:
        raise RuntimeError('MAPPING_POLICY_INVALID') from None
    exact = False
    root_ranges = []
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        fields = line.split(':')
        if (len(fields) != 3 or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*\$?|[0-9]+', fields[0])
                or any(not re.fullmatch(r'[0-9]+', x) for x in fields[1:])):
            raise RuntimeError('MAPPING_POLICY_INVALID')
        start, count = map(int, fields[1:])
        if start < 1 or count < 1 or start + count > 4294967295:
            raise RuntimeError('MAPPING_POLICY_INVALID')
        if fields[0] == 'root' or fields[0].isdigit() and int(fields[0]) == 0:
            if any(start < end and old < start + count for old, end in root_ranges):
                raise RuntimeError('MAPPING_POLICY_AMBIGUOUS')
            root_ranges.append((start, start + count))
            if start <= target < start + count:
                if fields[0] != 'root' or start != target or count != 1:
                    raise RuntimeError('MAPPING_POLICY_AMBIGUOUS')
                exact = True
    if exact:
        return data
    return data + (b'\n' if data and not data.endswith(b'\n') else b'') + f'root:{target}:1\n'.encode('ascii')


def signature(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def snapshot(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or st.st_mode & 0o022:
            raise RuntimeError('MAPPING_POLICY_FILE_UNSAFE')
        data = os.read(fd, 1048577)
        if len(data) > 1048576 or signature(os.fstat(fd)) != signature(st):
            raise RuntimeError('MAPPING_POLICY_CHANGED')
        if signature(os.lstat(path)) != signature(st):
            raise RuntimeError('MAPPING_POLICY_CHANGED')
        return st, data
    finally:
        os.close(fd)


def atomic_replace(path, previous, data):
    st, original = previous
    current_st, current = snapshot(path)
    if signature(current_st) != signature(st) or current != original:
        raise RuntimeError('MAPPING_POLICY_CHANGED')
    fd, temp = tempfile.mkstemp(prefix='.usbay-idmap-', dir=path.parent)
    try:
        os.fchmod(fd, stat.S_IMODE(st.st_mode))
        os.fchown(fd, st.st_uid, st.st_gid)
        with os.fdopen(fd, 'wb') as out:
            fd = None
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        latest_st, latest = snapshot(path)
        if signature(latest_st) != signature(st) or latest != original:
            raise RuntimeError('MAPPING_POLICY_CHANGED')
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        updated = snapshot(path)
        if updated[1] != data or stat.S_IMODE(updated[0].st_mode) != stat.S_IMODE(st.st_mode):
            raise RuntimeError('MAPPING_POLICY_WRITE_FAILED')
        return updated
    finally:
        if fd is not None:
            os.close(fd)
        if os.path.lexists(temp):
            os.unlink(temp)


def run_with_policy(uid, gid, callback):
    originals = [(Path('/etc/subuid'), snapshot(Path('/etc/subuid')), uid),
                 (Path('/etc/subgid'), snapshot(Path('/etc/subgid')), gid)]
    prepared = [(path, original, policy_extension(original[1], target)) for path, original, target in originals]
    changed = []
    try:
        for path, original, content in prepared:
            if content != original[1]:
                updated = atomic_replace(path, original, content)
                changed.append((path, original, updated))
        return callback()
    finally:
        errors = []
        for path, original, updated in reversed(changed):
            try:
                atomic_replace(path, updated, original[1])
            except BaseException:
                errors.append(True)
        if errors:
            raise RuntimeError('MAPPING_POLICY_RESTORE_FAILED')


def verified_source(repository, head, uid, gid):
    if not re.fullmatch(r'[0-9a-f]{40}', head):
        raise RuntimeError('EXPECTED_HEAD_REQUIRED')
    if repository.stat().st_uid != uid or repository.stat().st_gid != gid:
        raise RuntimeError('SOURCE_OWNER_BINDING_MISMATCH')
    git = ['/usr/bin/git', '-c', 'safe.directory=' + str(repository)]
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null'}
    actual = subprocess.check_output(git + ['rev-parse', 'HEAD'], cwd=repository, env=env, stderr=subprocess.DEVNULL, timeout=5).decode('ascii').strip()
    if actual != head:
        raise RuntimeError('SOURCE_HEAD_MISMATCH')
    for name in ('runner_bootstrap.py', 'isolation_preflight.py', 'result_contract.py', 'gidmap_guard.py', 'execution_boundary.py',
                 'offline_mail_contract.py', 'offline_mail_cases.py', 'runtime_artifact_contract.py',
                 'runtime_artifact_cases.py', 'runtime_dependencies.py', 'runtime_crypto.lock'):
        relative = 'validation/mail_readiness/' + name
        path = repository / relative
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_gid != gid or st.st_mode & 0o022:
            raise RuntimeError('SOURCE_FILE_UNSAFE')
        committed = subprocess.check_output(git + ['show', head + ':' + relative], cwd=repository, env=env, stderr=subprocess.DEVNULL, timeout=5)
        if path.read_bytes() != committed:
            raise RuntimeError('SOURCE_BYTES_MISMATCH')


# No exec occurs between user namespace creation and verified map publication:
# executing while the creator's IDs are unmapped can discard namespace capabilities.
MAPPING_BRIDGE = r"""
import ctypes
import os
import select
import sys
import time


def deny(reason):
    sys.stderr.write(reason + '\n')
    raise SystemExit(2)


def remaining_ns():
    remaining = deadline - time.monotonic_ns()
    if remaining <= 0:
        deny('MAPPING_DEADLINE_EXPIRED')
    return remaining


if len(sys.argv) < 5:
    deny('MAPPING_DEADLINE_INVALID')
ready, release = map(int, sys.argv[1:3])
with os.fdopen(ready, 'wb', buffering=0) as signal_ready, \
        os.fdopen(release, 'rb', buffering=0) as wait_for_mapping:
    value = sys.argv[3]
    if not 1 <= len(value) <= 19 or not value.isascii() or not value.isdecimal():
        deny('MAPPING_DEADLINE_INVALID')
    deadline = int(value)
    if not 0 < deadline <= 2**63 - 1 or str(deadline) != value:
        deny('MAPPING_DEADLINE_INVALID')
    if remaining_ns() > 50_000_000_000:
        deny('MAPPING_DEADLINE_INVALID')
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x10000000 | 0x40000000) != 0:  # CLONE_NEWUSER | CLONE_NEWNET
        raise SystemExit(2)
    namespace = os.readlink('/proc/self/ns/user').encode('ascii')
    if signal_ready.write(namespace) != len(namespace):
        deny('MAPPING_CHILD_NOT_READY')
    signal_ready.close()
    if not select.select([wait_for_mapping], [], [], remaining_ns() / 1_000_000_000)[0]:
        deny('MAPPING_DEADLINE_EXPIRED')
    if wait_for_mapping.read(1) != b'1':
        deny('MAPPING_CHILD_NOT_READY')
remaining_ns()
os.setresgid(0, 0, 0)
os.setresuid(0, 0, 0)
argv = ['/usr/bin/unshare', '--mount', '--pid', '--fork', '--kill-child',
        '/usr/bin/python3', '-I', '-B', *sys.argv[4:]]
remaining_ns()
os.execv('/usr/bin/unshare', argv)
"""

def publish_exact_maps(read, write, uid, gid):
    from gidmap_guard import apply_group_map, mapping_text

    uid_map, _ = mapping_text(uid, gid)
    if read('uid_map').strip() or read('gid_map').strip():
        raise RuntimeError('MAPPING_ALREADY_PUBLISHED')
    write('uid_map', uid_map)
    # This guard requires an empty gid_map and reads back deny before writing it.
    apply_group_map(read, write, uid, gid)


def map_waiting_process(pid, child_namespace, uid, gid):
    proc = os.open(f'/proc/{pid}', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        namespace = os.readlink('ns/user', dir_fd=proc)
        if (not re.fullmatch(r'user:\[[0-9]{1,20}\]', namespace)
                or namespace.encode('ascii') != child_namespace
                or namespace == os.readlink('/proc/self/ns/user')):
            raise RuntimeError('MAPPING_NAMESPACE_MISMATCH')

        def read(name):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=proc)
            with os.fdopen(fd, 'rb', buffering=0) as stream:
                value = stream.read(129)
            if len(value) > 128:
                raise RuntimeError('MAPPING_PROC_READ_INVALID')
            return value

        def write(name, value):
            fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=proc)
            with os.fdopen(fd, 'wb', buffering=0) as stream:
                if stream.write(value) != len(value):
                    raise RuntimeError('MAPPING_SHORT_WRITE')

        publish_exact_maps(read, write, uid, gid)
        if os.readlink('ns/user', dir_fd=proc) != namespace:
            raise RuntimeError('MAPPING_NAMESPACE_MISMATCH')
        return namespace
    finally:
        os.close(proc)


def mapped_launch(application, uid, gid):
    challenge = secrets.token_hex(16)
    deadline = time.monotonic_ns() + 50_000_000_000

    def remaining_seconds():
        remaining = deadline - time.monotonic_ns()
        if remaining <= 0:
            raise RuntimeError('MAPPING_DEADLINE_EXPIRED')
        return remaining / 1_000_000_000
    with ExitStack() as stack:
        ready_read, ready_write = os.pipe()
        ready = stack.enter_context(os.fdopen(ready_read, 'rb', buffering=0))
        signal = stack.enter_context(os.fdopen(ready_write, 'wb', buffering=0))
        release_read, release_write = os.pipe()
        wait = stack.enter_context(os.fdopen(release_read, 'rb', buffering=0))
        release = stack.enter_context(os.fdopen(release_write, 'wb', buffering=0))
        argv = ['/usr/bin/python3', '-I', '-B', '-c', MAPPING_BRIDGE, str(signal.fileno()),
                str(wait.fileno()), str(deadline), *application, '--namespace-challenge', challenge]
        process = subprocess.Popen(argv, pass_fds=(signal.fileno(), wait.fileno()),
                                   env={'PATH':'/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE':'1'},
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if process.stdout is not None:
            stack.callback(process.stdout.close)
        if process.stderr is not None:
            stack.callback(process.stderr.close)
        try:
            signal.close()
            wait.close()
            if not select.select([ready], [], [], min(5, remaining_seconds()))[0]:
                raise RuntimeError('MAPPING_CHILD_NOT_READY')
            child_namespace = ready.read(64)
            if not child_namespace or process.poll() is not None:
                raise RuntimeError('MAPPING_CHILD_NOT_READY')
            # The supervisor PID is ours, unreaped and pinned by proc directory FD.
            namespace = map_waiting_process(process.pid, child_namespace, uid, gid)
            if process.poll() is not None:
                raise RuntimeError('MAPPING_CHILD_NOT_READY')
            remaining_seconds()
            if release.write(b'1') != 1:
                raise RuntimeError('MAPPING_CHILD_NOT_READY')
            release.close()
            stdout, stderr = process.communicate(timeout=remaining_seconds())
        finally:
            release.close()
            if process.poll() is None:
                try:
                    process.kill()
                    process.communicate(timeout=5)
                    if process.poll() is None:
                        raise RuntimeError('MAPPING_CLEANUP_UNVERIFIED')
                except (OSError, subprocess.TimeoutExpired) as error:
                    raise RuntimeError('MAPPING_CLEANUP_UNVERIFIED') from error
    return (subprocess.CompletedProcess(argv[:4], process.returncode, stdout, stderr),
            namespace_continuity(namespace, challenge, stdout))


def namespace_continuity(namespace, challenge, stdout):
    if (type(namespace) is not str or not re.fullmatch(r'user:\[[0-9]{1,20}\]', namespace)
            or type(stdout) is not bytes or len(stdout) > 16384):
        return 'CHILD_OBSERVATION_MISSING'
    try:
        payload = json.loads(stdout)
    except (UnicodeError, ValueError):
        return 'CHILD_OBSERVATION_MISSING'
    value = payload.get('namespace_fingerprint') if type(payload) is dict else None
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{64}', value):
        return 'CHILD_OBSERVATION_MISSING'
    expected = hashlib.sha256((challenge + ':' + namespace).encode('ascii')).hexdigest()
    return 'SAME_USER_NAMESPACE' if value == expected else 'DIFFERENT_USER_NAMESPACE'


def launcher_diagnostics(stdout, stderr, exit_code):
    from result_contract import bounded_namespace_failures

    raw = stderr[:16384] if type(stderr) is bytes else b''
    categories = [code for code, needle in (
        ('UID_MAP_HELPER_ERROR', b'newuidmap'),
        ('GID_GUARD_ARGUMENTS_INVALID', b'GID_GUARD_ARGUMENTS_INVALID'), ('GID_GUARD_BINDING_INVALID', b'GID_GUARD_BINDING_INVALID'), ('GID_GUARD_BINDING_UNSAFE', b'GID_GUARD_BINDING_UNSAFE'), ('GID_GUARD_CALLER_INVALID', b'GID_GUARD_CALLER_INVALID'), ('GID_GUARD_DENIAL_NOT_PROVEN', b'GID_GUARD_DENIAL_NOT_PROVEN'), ('GID_GUARD_DIRECTORY_UNSAFE', b'GID_GUARD_DIRECTORY_UNSAFE'), ('GID_GUARD_FAILED', b'GID_GUARD_FAILED'), ('GID_GUARD_FINAL_STATE_INVALID', b'GID_GUARD_FINAL_STATE_INVALID'), ('GID_GUARD_ID_INVALID', b'GID_GUARD_ID_INVALID'), ('GID_GUARD_MAP_STATE_INVALID', b'GID_GUARD_MAP_STATE_INVALID'), ('GID_GUARD_NAMESPACE_INVALID', b'GID_GUARD_NAMESPACE_INVALID'), ('GID_GUARD_OWNER_INVALID', b'GID_GUARD_OWNER_INVALID'), ('GID_GUARD_RESOURCE_INVALID', b'GID_GUARD_RESOURCE_INVALID'), ('GID_GUARD_SETGROUPS_INVALID', b'GID_GUARD_SETGROUPS_INVALID'), ('GID_GUARD_SHORT_WRITE', b'GID_GUARD_SHORT_WRITE'), ('GID_GUARD_STATE_INVALID', b'GID_GUARD_STATE_INVALID'), ('GID_GUARD_TARGET_INVALID', b'GID_GUARD_TARGET_INVALID'), ('GID_MAP_HELPER_ERROR', b'newgidmap'),
        ('MAPPING_DEADLINE_INVALID', b'MAPPING_DEADLINE_INVALID'),
        ('MAPPING_DEADLINE_EXPIRED', b'MAPPING_DEADLINE_EXPIRED'),
        ('MAPPING_CHILD_NOT_READY', b'MAPPING_CHILD_NOT_READY'),
        ('ID_RANGE_NOT_ALLOWED', b'not allowed'), ('SETGROUPS_FAILED', b'setgroups failed'),
        ('SETUID_FAILED', b'setuid failed'), ('SETGID_FAILED', b'setgid failed'),
        ('UNSHARE_FAILED', b'unshare failed'), ('PERMISSION_DENIED', b'Permission denied'),
        ('OPERATION_NOT_PERMITTED', b'Operation not permitted'), ('WRITE_FAILED', b'write failed'),
        ('SETGROUPS_PATH', b'/proc/self/setgroups'), ('UID_MAP_PATH', b'/proc/self/uid_map'),
        ('GID_MAP_PATH', b'/proc/self/gid_map'), ('EXEC_FAILED', b'failed to execute'),
        ('FILE_NOT_FOUND', b'No such file or directory'), ('MODULE_NOT_FOUND', b'ModuleNotFoundError'),
        ('IMPORT_FAILED', b'ImportError'), ('PYTHON_STARTUP_FAILED', b'Fatal Python error'),
        ('PYTHON_FILE_OPEN_FAILED', b"can\'t open file"), ('MOUNT_FAILED', b'mount failed'),
        ('MOUNT_PROPAGATION_FAILED', b'mount propagation failed'), ('FORK_FAILED', b'fork failed'),
        ('ARGUMENT_INVALID', b'unrecognized arguments'), ('MAPPING_INVALID', b'invalid mapping'),
        ('OPTION_UNRECOGNIZED', b'unrecognized option')) if needle in raw]
    child = {}
    if type(stdout) is bytes and len(stdout) <= 16384:
        try:
            value = json.loads(stdout)
            if type(value) is dict:
                child = value
        except (ValueError, UnicodeError):
            pass
    stages = {'RUNTIME_BINDING','SOURCE_OWNER_BINDING','NAMESPACE_IDENTITY','MOUNT_NAMESPACE_PRIVATE','RUNTIME_BIND',
              'SOURCE_BIND','DEPENDENCY_BIND','DEVICE_BIND','CHROOT','DROP_CAPABILITIES','KERNEL_RESTRICTIONS','FRESH_CHILD_CONTROLS'}
    types = {'PermissionError','OSError','RuntimeError','CalledProcessError','TimeoutExpired'}
    return {'stage':child.get('stage') if type(child.get('stage')) is str and child['stage'] in stages else 'NAMESPACE_LAUNCH',
            'namespace_failures': (bounded_namespace_failures(child.get('namespace_failures'))
                                   if child.get('stage') == 'NAMESPACE_IDENTITY' else []),
            'error':child.get('error') if type(child.get('error')) is str and child['error'] in types else 'RuntimeError',
            'errno':child.get('errno') if type(child.get('errno')) is int else None,
            'launcher_categories':categories,
            'launcher_exit':exit_code if type(exit_code) is int and -255 <= exit_code <= 255 else None,
            'mapping_policy_restored':True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--expected-head', required=True)
    parser.add_argument('--uid', required=True, type=int)
    parser.add_argument('--gid', required=True, type=int)
    parser.add_argument('--temporary', required=True, type=Path)
    parser.add_argument('--offline-mail', action='store_true')
    parser.add_argument('--runtime-artifacts', action='store_true')
    args = parser.parse_args()
    if args.runtime_artifacts:
        args.offline_mail = True
    try:
        uid, gid = owner_id(args.uid), owner_id(args.gid)
        if os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0):
            raise RuntimeError('BOOTSTRAP_ROOT_REQUIRED')
        if os.environ.get('SUDO_UID') != str(uid) or os.environ.get('SUDO_GID') != str(gid):
            raise RuntimeError('BOOTSTRAP_CALLER_MISMATCH')
        repository = Path(__file__).resolve().parents[2]
        verified_source(repository, args.expected_head, uid, gid)
        base = args.temporary.resolve(strict=True)
        if args.temporary != base or base.parent != Path('/tmp') or not base.name.startswith('usbay-synthetic-preflight-'):
            raise RuntimeError('TEMPORARY_PATH_INVALID')
        st = base.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or st.st_gid != gid or stat.S_IMODE(st.st_mode) != 0o700:
            raise RuntimeError('TEMPORARY_OWNER_MISMATCH')
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        if args.offline_mail:
            from offline_mail_contract import verify_staged_source
            verify_staged_source(repository, args.expected_head, base / 'source', uid, gid,
                                 runtime_artifacts=args.runtime_artifacts)
        dependency_binding = ''
        if args.runtime_artifacts:
            from runtime_dependencies import verify_prepared_dependencies
            dependency_binding = verify_prepared_dependencies(base, uid, gid)
        lock = os.open('/run/usbay-synthetic-idmap.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            st = os.fstat(lock)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
                raise RuntimeError('BOOTSTRAP_LOCK_UNSAFE')
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.setgroups([])
            if os.getgroups():
                raise RuntimeError('SUPPLEMENTARY_GROUPS_NOT_EMPTY')
            application = [str(repository / 'validation/mail_readiness/isolation_preflight.py'),
                           '--inside', str(base), '--inside-host-uid', str(uid), '--inside-host-gid', str(gid)]
            if args.offline_mail:
                application.extend(['--offline-mail', '--expected-head', args.expected_head])
            if args.runtime_artifacts:
                application.extend(['--runtime-artifacts', '--dependency-binding', dependency_binding])
            result, continuity = run_with_policy(uid, gid, lambda: mapped_launch(application, uid, gid))
        finally:
            os.close(lock)
        # Return only bounded classification/identity/control JSON, never raw stderr.
        if result.returncode:
            safe = launcher_diagnostics(result.stdout, result.stderr, result.returncode)
            safe['namespace_continuity'] = continuity
            print(json.dumps(safe))
            return 2
        payload = json.loads(result.stdout)
        if type(payload) is not dict:
            raise RuntimeError('BOOTSTRAP_RESULT_INVALID')
        payload.pop('namespace_fingerprint', None)
        payload['namespace_continuity'] = continuity
        payload['mapping_policy_restored'] = True
        print(json.dumps(payload))
        return 0
    except BaseException as error:
        # Exception messages can contain paths/data; do not print them.
        print(json.dumps({'stage':'EPHEMERAL_MAPPING_BOOTSTRAP', 'error':type(error).__name__,
                          'errno':getattr(error,'errno',None), 'bootstrap_reason':safe_reason(error)}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
