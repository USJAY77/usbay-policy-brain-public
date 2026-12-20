"""Pure and disposable-file tests; never invoke sudo, namespaces or /etc writes."""
import copy
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import runner_bootstrap as b
from result_contract import namespace_identity_pass, fresh_identity_pass


class PolicyTests(unittest.TestCase):
    def test_bootstrap_error_reason_does_not_expose_input(self):
        self.assertEqual(b.safe_reason(RuntimeError('PRIVATE_CANARY')), 'BOOTSTRAP_ERROR')
        self.assertEqual(b.safe_reason(RuntimeError('MAPPING_POLICY_CHANGED')), 'MAPPING_POLICY_CHANGED')
        self.assertEqual(b.safe_reason(RuntimeError('RUNTIME_DEPENDENCY_WHEEL_UNTRUSTED')),
                         'RUNTIME_DEPENDENCY_WHEEL_UNTRUSTED')

    def test_append_only_exact_single_id(self):
        original=b'# preserved\nrunner:100000:65536\n'
        self.assertEqual(b.policy_extension(original,1001),original+b'root:1001:1\n')

    def test_exact_existing_grant_is_unchanged(self):
        raw=b'root:1001:1\n'
        self.assertEqual(b.policy_extension(raw,1001),raw)

    def test_missing_final_newline_preserved_with_separator(self):
        self.assertEqual(b.policy_extension(b'runner:100000:65536',1001),b'runner:100000:65536\nroot:1001:1\n')

    def test_root_ids_and_ambiguous_ids_rejected(self):
        for value in (0,-1,True,'1001','*',2147483648):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                b.policy_extension(b'',value)

    def test_malformed_policy_rejected(self):
        for raw in (b'\xff',b'root:*:1',b'root:0:1',b'root:1001:0',b'root:1:4294967295',b'broken',b'x'*1048577):
            with self.subTest(raw_size=len(raw)),self.assertRaises(RuntimeError):
                b.policy_extension(raw,1001)

    def test_broad_overlapping_root_grant_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'AMBIGUOUS'):
            b.policy_extension(b'root:1000:10\n',1001)

    def test_duplicate_root_grant_rejected(self):
        with self.assertRaisesRegex(RuntimeError,'AMBIGUOUS'):
            b.policy_extension(b'root:1001:1\nroot:1001:1\n',1001)

    def test_numeric_root_alias_rejected_for_target(self):
        with self.assertRaisesRegex(RuntimeError,'AMBIGUOUS'):
            b.policy_extension(b'0:1001:1\n',1001)

    def test_existing_unrelated_policy_is_preserved(self):
        raw=b'root:2000:1\nrunner:100000:65536\n'
        self.assertEqual(b.policy_extension(raw,1001),raw+b'root:1001:1\n')


class PolicyTransactionTests(unittest.TestCase):
    def setUp(self):
        self.state={Path('/etc/subuid'):b'runner:100000:65536\n',Path('/etc/subgid'):b'runner:100000:65536\n'}
        self.original=copy.deepcopy(self.state)
        self.serial=0

    def snapshot(self,path):
        return (self.serial,self.state[path])

    def replace(self,path,old,new):
        if self.state[path]!=old[1]:raise RuntimeError('MAPPING_POLICY_CHANGED')
        self.state[path]=new
        self.serial+=1
        return self.snapshot(path)

    def test_callback_runs_only_after_both_grants_and_restores(self):
        def callback():
            self.assertTrue(all(b'root:1001:1' in x for x in self.state.values()))
            return 7
        with patch.object(b,'snapshot',self.snapshot),patch.object(b,'atomic_replace',self.replace):
            self.assertEqual(b.run_with_policy(1001,1001,callback),7)
        self.assertEqual(self.state,self.original)

    def test_callback_failure_restores_both(self):
        def callback():raise RuntimeError('SYNTHETIC_FAILURE')
        with patch.object(b,'snapshot',self.snapshot),patch.object(b,'atomic_replace',self.replace):
            with self.assertRaisesRegex(RuntimeError,'SYNTHETIC_FAILURE'):
                b.run_with_policy(1001,1001,callback)
        self.assertEqual(self.state,self.original)

    def test_second_write_failure_prevents_launch_and_restores_first(self):
        launched=[]
        def replace(path,old,new):
            if path.name=='subgid':raise RuntimeError('SECOND_WRITE_FAILED')
            return self.replace(path,old,new)
        with patch.object(b,'snapshot',self.snapshot),patch.object(b,'atomic_replace',replace):
            with self.assertRaisesRegex(RuntimeError,'SECOND_WRITE_FAILED'):
                b.run_with_policy(1001,1001,lambda:launched.append(True))
        self.assertEqual(launched,[])
        self.assertEqual(self.state,self.original)

    def test_concurrent_mutation_is_not_overwritten_during_restore(self):
        def callback():self.state[Path('/etc/subgid')]=b'changed-by-other\n'
        with patch.object(b,'snapshot',self.snapshot),patch.object(b,'atomic_replace',self.replace):
            with self.assertRaisesRegex(RuntimeError,'RESTORE_FAILED'):
                b.run_with_policy(1001,1001,callback)
        self.assertEqual(self.state[Path('/etc/subgid')],b'changed-by-other\n')
        self.assertEqual(self.state[Path('/etc/subuid')],self.original[Path('/etc/subuid')])

    def test_invalid_second_policy_stops_before_any_write(self):
        self.state[Path('/etc/subgid')]=b'invalid'
        with patch.object(b,'snapshot',self.snapshot),patch.object(b,'atomic_replace') as writer:
            with self.assertRaises(RuntimeError):b.run_with_policy(1001,1001,lambda:None)
            writer.assert_not_called()

    def test_changed_snapshot_stops_atomic_replace(self):
        with patch.object(b,'snapshot',return_value=(SimpleNamespace(),b'changed')):
            with patch.object(b,'signature',return_value=1):
                with self.assertRaisesRegex(RuntimeError,'CHANGED'):
                    b.atomic_replace(Path('/unused'),(SimpleNamespace(),b'original'),b'new')

    def test_symlink_policy_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'target';target.write_bytes(b'')
            link=Path(tmp)/'link';link.symlink_to(target)
            with self.assertRaises(OSError):b.snapshot(link)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.value={'uids':[0,0,0],'gids':[0,0,0],'groups':[], 'setgroups_denied':True,
                    'uid_map':[[0,1001,1]],'gid_map':[[0,1002,1]]}

    def test_exact_identity_passes(self):
        self.assertTrue(namespace_identity_pass(self.value,1001,1002))

    def test_wrong_or_broadened_mapping_fails(self):
        for key,mapping in (('uid_map',[[0,0,1]]),('gid_map',[[0,1002,2]]),('uid_map',[[0,1001,1],[1,2000,1]]),('uid_map',[[False,1001,1]])):
            value=copy.deepcopy(self.value);value[key]=mapping
            self.assertFalse(namespace_identity_pass(value,1001,1002))

    def test_inherited_groups_or_enabled_setgroups_fail(self):
        for key,val in (('groups',[1001]),('setgroups_denied',False),('uids',[0,0,1001]),('gids',[0,0,True])):
            value=copy.deepcopy(self.value);value[key]=val
            self.assertFalse(namespace_identity_pass(value,1001,1002))

    def test_missing_and_extra_identity_evidence_fail(self):
        value=copy.deepcopy(self.value);value.pop('uid_map')
        self.assertFalse(namespace_identity_pass(value,1001,1002))
        value=copy.deepcopy(self.value);value['extra']=True
        self.assertFalse(namespace_identity_pass(value,1001,1002))

    def test_fresh_child_requires_denied_setgroups(self):
        value={k:self.value[k] for k in ('uids','gids','groups','setgroups_denied')}
        self.assertTrue(fresh_identity_pass(value))
        value['setgroups_denied']=1
        self.assertFalse(fresh_identity_pass(value))


if __name__=='__main__':unittest.main()


class LauncherDiagnosticsTests(unittest.TestCase):
    def test_setgroups_write_failure_has_only_fixed_categories(self):
        result=b.launcher_diagnostics(b'', b'unshare: write failed /proc/self/setgroups: Permission denied PRIVATE_CANARY',1)
        self.assertEqual(result['launcher_categories'],['PERMISSION_DENIED','WRITE_FAILED','SETGROUPS_PATH'])
        self.assertNotIn('PRIVATE_CANARY',str(result))
        self.assertTrue(result['mapping_policy_restored'])

    def test_unknown_output_is_not_echoed(self):
        result=b.launcher_diagnostics(b'{"stage":"PRIVATE_CANARY","error":"PRIVATE_CANARY","errno":true}',b'PRIVATE_CANARY',2)
        self.assertEqual(result['stage'],'NAMESPACE_LAUNCH')
        self.assertIsNone(result['errno'])
        self.assertEqual(result['launcher_exit'],2)
        self.assertNotIn('PRIVATE_CANARY',str(result))

    def test_signal_exit_is_preserved(self):
        self.assertEqual(b.launcher_diagnostics(b'',b'',-11)['launcher_exit'],-11)

    def test_child_stage_is_preserved(self):
        result=b.launcher_diagnostics(b'{"stage":"CHROOT","error":"PermissionError","errno":13}',b'',2)
        self.assertEqual((result['stage'],result['error'],result['errno']),('CHROOT','PermissionError',13))

    def test_oversized_unknown_stdout_cannot_inject_fields(self):
        result=b.launcher_diagnostics(b'x'*16385,b'',1)
        self.assertEqual(result['stage'],'NAMESPACE_LAUNCH')


class NamespaceContinuityTests(unittest.TestCase):
    def test_namespace_observation_only_reports_bounded_comparison(self):
        import json
        from isolation_preflight import child_namespace_fingerprint
        from result_contract import failure_summary

        challenge = 'a' * 32
        for label, child in (('SAME_USER_NAMESPACE', 'user:[123]'),
                             ('DIFFERENT_USER_NAMESPACE', 'user:[456]'),
                             ('CHILD_OBSERVATION_MISSING', 'PRIVATE_CANARY')):
            with self.subTest(label=label):
                with patch('isolation_preflight.os.readlink', return_value=child):
                    digest = child_namespace_fingerprint(challenge)
                payload = json.dumps({'namespace_fingerprint': digest})
                self.assertEqual(b.namespace_continuity('user:[123]', challenge, payload.encode()), label)
                safe = failure_summary(json.dumps({'namespace_continuity': label,
                                                   'namespace_fingerprint': digest}), '')
                self.assertEqual(safe['namespace_continuity'], label)
                self.assertNotIn('namespace_fingerprint', safe)
        self.assertEqual(b.namespace_continuity('user:[123]', challenge, b''), 'CHILD_OBSERVATION_MISSING')
        self.assertEqual(failure_summary('{"namespace_continuity":"PRIVATE_CANARY"}', '')
                         ['namespace_continuity'], 'UNKNOWN')


class DirectMappingTests(unittest.TestCase):
    def test_denial_is_read_back_before_gid_publication(self):
        state = {'uid_map': b'', 'gid_map': b'', 'setgroups': b'allow'}
        calls = []

        def read(name):
            calls.append(('read', name))
            return state[name]

        def write(name, value):
            calls.append(('write', name))
            state[name] = value

        b.publish_exact_maps(read, write, 1001, 1002)
        deny = calls.index(('write', 'setgroups'))
        gid = calls.index(('write', 'gid_map'))
        self.assertIn(('read', 'setgroups'), calls[deny + 1:gid])
        self.assertEqual(state, {'uid_map': b'0 1001 1\n', 'gid_map': b'0 1002 1\n',
                                 'setgroups': b'deny\n'})

    def test_unproven_denial_never_publishes_gid_map(self):
        state = {'uid_map': b'', 'gid_map': b'', 'setgroups': b'allow'}

        def write(name, value):
            if name != 'setgroups':
                state[name] = value

        with self.assertRaisesRegex(RuntimeError, 'GID_GUARD_DENIAL_NOT_PROVEN'):
            b.publish_exact_maps(state.__getitem__, write, 1001, 1002)
        self.assertEqual(state['gid_map'], b'')

    def test_existing_mapping_is_never_overwritten(self):
        state = {'uid_map': b'0 5 1', 'gid_map': b'', 'setgroups': b'allow'}
        with self.assertRaisesRegex(RuntimeError, 'MAPPING_ALREADY_PUBLISHED'):
            b.publish_exact_maps(state.__getitem__, state.__setitem__, 1001, 1002)
        self.assertEqual(state['gid_map'], b'')

    def test_bootstrap_refuses_other_user_namespace_before_any_mapping(self):
        with patch.object(b.os, 'open', return_value=19), patch.object(b.os, 'close'), \
                patch.object(b.os, 'readlink', return_value='user:[456]'), \
                patch.object(b, 'publish_exact_maps') as map_ids:
            with self.assertRaisesRegex(RuntimeError, 'MAPPING_NAMESPACE_MISMATCH'):
                b.map_waiting_process(72, b'user:[123]', 1001, 1002)
        map_ids.assert_not_called()

    def test_failed_map_closes_gate_and_terminates_waiting_process(self):
        process = Mock(pid=72, stdout=None, stderr=None)
        process.poll.return_value = None
        observed = []

        def create(argv, *, pass_fds, **options):
            signal, wait = pass_fds
            os.write(signal, b'user:[123]')
            copied_wait = os.dup(wait)
            self.addCleanup(os.close, copied_wait)

            def finish(*, timeout):
                observed.append(os.read(copied_wait, 1))
                process.poll.return_value = -9
                return b'', b''
            process.communicate.side_effect = finish
            return process

        with patch.object(b.subprocess, 'Popen', side_effect=create), \
                patch.object(b, 'map_waiting_process', side_effect=RuntimeError('GID_GUARD_DENIAL_NOT_PROVEN')):
            with self.assertRaisesRegex(RuntimeError, 'GID_GUARD_DENIAL_NOT_PROVEN'):
                b.mapped_launch(['inert'], 1001, 1002)
        process.kill.assert_called_once_with()
        self.assertEqual(observed, [b''])


class ParentDeadlineTests(unittest.TestCase):
    def parent_run(self, map_finishes_at, *, before_ready=True, cleanup_timeout=False, expected=None):
        start = 10_000_000_000
        clock = start
        process = Mock(pid=72, returncode=0)
        process.poll.return_value = None
        logs = []
        deadlines = []

        def spawn(argv, *, pass_fds, **options):
            deadlines.append(argv[7])
            ready, release = pass_fds
            if before_ready:
                os.write(ready, b'user:[123]')
            child_release = os.dup(release)
            self.addCleanup(os.close, child_release)

            def finish(*, timeout):
                logs.append((timeout, os.read(child_release, 1)))
                if cleanup_timeout:
                    raise b.subprocess.TimeoutExpired('inert', timeout)
                process.poll.return_value = 0
                return b'{}', b''
            process.communicate.side_effect = finish
            return process

        def mapping(*args):
            nonlocal clock
            clock = start + map_finishes_at * 1_000_000_000
            return 'user:[123]'

        with patch.object(b.subprocess, 'Popen', side_effect=spawn), \
                patch.object(b, 'map_waiting_process', side_effect=mapping) as map_ids, \
                patch.object(b.time, 'monotonic_ns', side_effect=lambda: clock):
            if expected is None:
                result, _ = b.mapped_launch(['inert'], 1001, 1002)
                self.assertEqual(result.returncode, 0)
                process.kill.assert_not_called()
            else:
                with self.assertRaisesRegex(RuntimeError, expected):
                    b.mapped_launch(['inert'], 1001, 1002)
                process.kill.assert_called_once_with()
            if not before_ready:
                map_ids.assert_not_called()
        self.assertEqual(deadlines, ['60000000000'])
        process.stdout.close.assert_called_once_with()
        process.stderr.close.assert_called_once_with()
        return logs

    def test_release_before_deadline_uses_remaining_budget(self):
        self.assertEqual(self.parent_run(7), [(43.0, b'1')])

    def test_release_at_deadline_leaves_eof(self):
        self.assertEqual(self.parent_run(50, expected='MAPPING_DEADLINE_EXPIRED'), [(5, b'')])

    def test_historical_51_second_delay_leaves_eof(self):
        self.assertEqual(self.parent_run(51, expected='MAPPING_DEADLINE_EXPIRED'), [(5, b'')])

    def test_missing_ready_signal_leaves_eof(self):
        self.assertEqual(self.parent_run(0, before_ready=False, expected='MAPPING_CHILD_NOT_READY'),
                         [(5, b'')])

    def test_cleanup_timeout_is_distinct_and_pipe_stays_closed(self):
        self.assertEqual(self.parent_run(51, cleanup_timeout=True, expected='MAPPING_CLEANUP_UNVERIFIED'),
                         [(5, b'')])


class BridgeDeadlineTests(unittest.TestCase):
    def bridge_run(self, deadline, times, *, release=b'1', readable=True, reason=None):
        ready = io.BytesIO()
        waiting = io.BytesIO(release)
        libc = Mock()
        libc.unshare.return_value = 0
        args = ['bridge', '7', '8'] if deadline is None else ['bridge', '7', '8', deadline, 'inert']
        stderr = io.StringIO()
        clock = Mock(side_effect=times)
        execv = Mock()
        setresuid = Mock()
        setresgid = Mock()
        modules = {
            'ctypes': SimpleNamespace(CDLL=Mock(return_value=libc)),
            'os': SimpleNamespace(fdopen=Mock(side_effect=lambda fd, *args, **kwargs: {7: ready, 8: waiting}[fd]),
                                  readlink=Mock(return_value='user:[123]'), execv=execv,
                                  setresuid=setresuid, setresgid=setresgid),
            'select': SimpleNamespace(select=Mock(return_value=([waiting] if readable else [], [], []))),
            'sys': SimpleNamespace(argv=args, stderr=stderr),
            'time': SimpleNamespace(monotonic_ns=clock),
        }

        def restricted_import(name, *args, **kwargs):
            return modules[name]

        scope = {'__builtins__': {
            '__import__': restricted_import, 'len': len, 'map': map,
            'int': int, 'str': str, 'SystemExit': SystemExit,
        }}
        if reason is None:
            exec(b.MAPPING_BRIDGE, scope)
            execv.assert_called_once()
            self.assertEqual(execv.call_args.args[1][-1], 'inert')
            self.assertNotIn(deadline, execv.call_args.args[1])
            setresgid.assert_called_once_with(0, 0, 0)
            setresuid.assert_called_once_with(0, 0, 0)
        else:
            with self.assertRaises(SystemExit) as stopped:
                exec(b.MAPPING_BRIDGE, scope)
            self.assertEqual(stopped.exception.code, 2)
            self.assertEqual(stderr.getvalue(), reason + '\n')
            execv.assert_not_called()
        if deadline is not None:
            self.assertTrue(ready.closed and waiting.closed)
        return libc.unshare

    def test_valid_release_reaches_exec_without_forwarding_deadline(self):
        self.bridge_run('50', [5, 6, 8, 9]).assert_called_once()

    def test_expiry_after_release_denies_exec(self):
        self.bridge_run('50', [5, 6, 50], reason='MAPPING_DEADLINE_EXPIRED')

    def test_expiry_during_identity_transition_denies_exec(self):
        self.bridge_run('50', [5, 6, 40, 51], reason='MAPPING_DEADLINE_EXPIRED')

    def test_expired_deadline_avoids_namespace_creation(self):
        self.bridge_run('50', [50], reason='MAPPING_DEADLINE_EXPIRED').assert_not_called()

    def test_missing_or_invalid_deadline_avoids_namespace_creation(self):
        for value in (None, '', '0', '-1', '050', '9' * 20, '９', '9223372036854775808'):
            with self.subTest(value=value):
                self.bridge_run(value, [], reason='MAPPING_DEADLINE_INVALID').assert_not_called()

    def test_deadline_outside_shared_budget_avoids_namespace_creation(self):
        self.bridge_run('50000000001', [0], reason='MAPPING_DEADLINE_INVALID').assert_not_called()

    def test_denied_release_and_wrong_signal_never_exec(self):
        for value in (b'', b'0'):
            with self.subTest(value=value):
                self.bridge_run('50', [5, 6], release=value, reason='MAPPING_CHILD_NOT_READY')

    def test_wait_timeout_never_exec(self):
        self.bridge_run('50', [5, 6], readable=False, reason='MAPPING_DEADLINE_EXPIRED')
