"""Project exact immutable Git blobs for standalone component validation.

No application import, working-tree copy, source execution or authority issuance.
The receipt binds bytes to the requested commit/tree; it is not an attestation.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

GIT = '/usr/bin/git'
MANIFEST = 'validation/rfc3161/candidate-files.json'
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
RECEIPT = "component-projection-receipt.json"
BUILD_OUTPUTS = {
    "audit/rfc3161_info",
    "validation/rfc3161/tests/make_memory_tsa_vectors",
}


class ProjectionError(RuntimeError):
    pass


def _git(root: Path, *args: str, data: bytes = b"") -> bytes:
    try:
        result=subprocess.run([GIT,*args],cwd=root,
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C','GIT_CONFIG_NOSYSTEM':'1',
                 'GIT_CONFIG_GLOBAL':os.devnull,'GIT_CONFIG_SYSTEM':os.devnull},
            input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            timeout=10,check=False)
        if result.returncode:raise ProjectionError('SOURCE_GIT_FAILED')
        return result.stdout
    except (OSError,subprocess.TimeoutExpired):
        raise ProjectionError('SOURCE_GIT_UNAVAILABLE') from None


def _blob(root: Path, sha: str) -> bytes:
    size=_git(root,'cat-file','-s',sha).strip()
    if not re.fullmatch(rb'[0-9]{1,9}',size) or int(size)>MAX_FILE:
        raise ProjectionError('SOURCE_FILE_TOO_LARGE')
    raw=_git(root,'cat-file','blob',sha)
    if len(raw)!=int(size) or hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=sha:
        raise ProjectionError('SOURCE_BLOB_MISMATCH')
    return raw


def _entries(root: Path, commit: str, paths: list[str]) -> dict:
    values={}
    for raw in _git(root,'ls-tree','-r','-z','--full-tree',commit,'--',*paths).split(b'\0'):
        if not raw:continue
        try:
            metadata,name=raw.split(b'\t',1);mode,kind,sha=metadata.split(b' ')
            path=name.decode('ascii');blob=sha.decode('ascii')
        except (ValueError,UnicodeError):raise ProjectionError('SOURCE_TREE_INVALID') from None
        if (path in values or mode not in {b'100644',b'100755'} or kind!=b'blob'
                or not re.fullmatch(r'[0-9a-f]{40}',blob)):
            raise ProjectionError('SOURCE_FILE_TYPE_INVALID')
        values[path]=blob
    if set(values)!=set(paths):raise ProjectionError('SOURCE_FILE_MISSING')
    return values


def _strict_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ProjectionError('SOURCE_MANIFEST_INVALID')
        result[key]=value
    return result


def project(source: Path | str, destination: Path | str, *, commit: str, tree: str) -> dict:
    if any(type(x) is not str or not re.fullmatch(r'[0-9a-f]{40}',x) for x in (commit,tree)):
        raise ProjectionError('SOURCE_REFERENCE_INVALID')
    root=Path(source).absolute();target=Path(destination).absolute()
    if (not root.is_dir() or root.resolve(strict=True)!=root or
            _git(root,'rev-parse','--show-toplevel').decode().strip()!=str(root)):
        raise ProjectionError('SOURCE_ROOT_INVALID')
    if _git(root,'rev-parse','HEAD').decode().strip()!=commit or _git(root,'rev-parse','HEAD^{tree}').decode().strip()!=tree:
        raise ProjectionError('SOURCE_IDENTITY_MISMATCH')
    if (target.exists() or target.is_symlink() or target==root or root in target.parents
            or not target.parent.is_dir() or target.parent.resolve(strict=True)!=target.parent):
        raise ProjectionError('PROJECTION_DESTINATION_INVALID')
    manifest_blob=_entries(root,commit,[MANIFEST])[MANIFEST]
    try:
        manifest=json.loads(_blob(root,manifest_blob),object_pairs_hook=_strict_pairs)
    except ProjectionError:raise
    except Exception:raise ProjectionError('SOURCE_MANIFEST_INVALID') from None
    if (type(manifest) is not dict or set(manifest)!={'schema','files'}
            or manifest['schema']!='usbay.native_component_projection.v1'
            or type(manifest['files']) is not list or not 1<=len(manifest['files'])<=100):
        raise ProjectionError('SOURCE_MANIFEST_INVALID')
    paths=manifest['files']
    if any(type(x) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*',x)
           or any(part in {'.','..'} for part in x.split('/')) for x in paths):
        raise ProjectionError('SOURCE_PATH_INVALID')
    if len(set(paths))!=len(paths) or MANIFEST not in paths or 'component-projection-receipt.json' in paths:
        raise ProjectionError('SOURCE_MANIFEST_INVALID')
    entries=_entries(root,commit,paths);payloads={};total=0
    for name,blob in entries.items():
        payloads[name]=_blob(root,blob);total+=len(payloads[name])
        if total>MAX_TOTAL:raise ProjectionError('SOURCE_TOTAL_TOO_LARGE')
    target.mkdir(mode=0o700)
    for name,raw in payloads.items():
        file=target/name;file.parent.mkdir(parents=True,exist_ok=True)
        descriptor=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(descriptor,'wb') as stream:stream.write(raw)
    if _git(root,'rev-parse','HEAD').decode().strip()!=commit or _git(root,'rev-parse','HEAD^{tree}').decode().strip()!=tree:
        raise ProjectionError('SOURCE_CHANGED_DURING_PROJECTION')
    receipt={'schema':'usbay.native_component_projection_receipt.v1',
        'status':'PROJECTED_FOR_COMPONENT_TESTS','commit':commit,'tree':tree,
        'manifest_git_blob':manifest_blob,
        'files':{name:{'git_blob':entries[name],'sha256':hashlib.sha256(raw).hexdigest(),
                        'bytes':len(raw)} for name,raw in sorted(payloads.items())},
        'scope':'EXACT_SOURCE_BYTES_ONLY_NOT_AUTHORITY_OR_DEPLOYMENT'}
    (target/'component-projection-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    return receipt


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--source',required=True)
    parser.add_argument('--destination',required=True);parser.add_argument('--commit',required=True);parser.add_argument('--tree',required=True)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--verify',action='store_true')
    mode.add_argument('--verify-after-build',action='store_true')
    mode.add_argument('--validation-git',action='store_true')
    args=parser.parse_args()
    try:
        operation=(project_validation_git if args.validation_git
                   else verify_projection if args.verify or args.verify_after_build else project)
        options = {"allow_build_outputs": True} if args.verify_after_build else {}
        result=operation(args.source,args.destination,commit=args.commit,tree=args.tree,**options)
        print(json.dumps({'status':result['status'],'commit':result['commit'],'tree':result['tree'],'files':len(result['files'])}))
        return 0
    except ProjectionError as error:reason=str(error)
    except Exception:reason='PROJECTION_FAILED'
    print(json.dumps({'status':'FAIL','reason':reason}));return 1


def verify_projection(source, destination, *, commit, tree, allow_build_outputs=False):
    target=Path(destination).absolute()
    if not target.is_dir() or target.resolve(strict=True)!=target:
        raise ProjectionError('PROJECTION_ROOT_INVALID')
    with tempfile.TemporaryDirectory(prefix='usbay-source-recheck-') as temporary:
        expected=project(source,Path(temporary)/'expected',commit=commit,tree=tree)
    if not (target / RECEIPT).is_file() or (target / RECEIPT).is_symlink():
        raise ProjectionError("PROJECTED_RECEIPT_INVALID")
    if (target / RECEIPT).read_bytes() != (json.dumps(expected, sort_keys=True, indent=2) + "\n").encode():
        raise ProjectionError("PROJECTED_RECEIPT_INVALID")
    allowed = set(expected["files"]) | {RECEIPT}
    optional = BUILD_OUTPUTS if allow_build_outputs else set()
    observed = set()
    for folder, directories, files in os.walk(target, followlinks=False):
        relative = Path(folder).relative_to(target)
        if not relative.parts and ".git" in directories:
            git_dir = target / ".git"
            if (git_dir.is_symlink() or (git_dir / "objects/info/alternates").exists()
                    or (git_dir / "objects/info/alternates").is_symlink()
                    or _git(target, "remote").strip()
                    or _git(target, "rev-parse", "HEAD").decode().strip() != commit
                    or _git(target, "rev-parse", "HEAD^{tree}").decode().strip() != tree):
                raise ProjectionError("PROJECTED_GIT_IDENTITY_MISMATCH")
            directories.remove(".git")
        for directory in directories:
            name = (relative / directory).as_posix()
            if (Path(folder, directory).is_symlink()
                    or not any(path.startswith(name + "/") for path in allowed | optional)):
                raise ProjectionError("PROJECTED_SOURCE_INVENTORY_INVALID")
        for filename in files:
            path = Path(folder, filename)
            name = (relative / filename).as_posix()
            info = path.lstat()
            if name not in allowed | optional or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ProjectionError("PROJECTED_SOURCE_INVENTORY_INVALID")
            observed.add(name)
    if not allowed <= observed:
        raise ProjectionError("PROJECTED_SOURCE_INVENTORY_INVALID")
    for name,identity in expected['files'].items():
        file=target/name
        if file.parent.resolve(strict=True)!=file.parent:
            raise ProjectionError('PROJECTED_SOURCE_CHANGED')
        before=file.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size>MAX_FILE:
            raise ProjectionError('PROJECTED_SOURCE_CHANGED')
        descriptor=os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(descriptor,'rb') as stream:
            selected=os.fstat(stream.fileno());raw=stream.read(MAX_FILE+1);after=os.fstat(stream.fileno())
        named=file.lstat()
        stamp=lambda value:(value.st_dev,value.st_ino,value.st_mode,value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
        if (stamp(before)!=stamp(selected) or stamp(before)!=stamp(after) or stamp(before)!=stamp(named)
                or len(raw)!=identity['bytes'] or hashlib.sha256(raw).hexdigest()!=identity['sha256']):
            raise ProjectionError('PROJECTED_SOURCE_CHANGED')
    expected['status']='PROJECTED_SOURCE_REVERIFIED'
    return expected


def project_validation_git(source, destination, *, commit, tree):
    """Provide exact Git identity to tests without copying checkout trust or history."""
    receipt = verify_projection(source, destination, commit=commit, tree=tree)
    root = Path(source).absolute()
    target = Path(destination).absolute()
    git_dir = target / ".git"
    if git_dir.exists() or git_dir.is_symlink():
        raise ProjectionError("PROJECTED_GIT_ALREADY_EXISTS")
    _git(target, "init", "--quiet", "--object-format=sha1", "--template=")
    for kind, oid in (("commit", commit), ("tree", tree)):
        if int(_git(root, "cat-file", "-s", oid)) > MAX_FILE:
            raise ProjectionError("SOURCE_FILE_TOO_LARGE")
        raw = _git(root, "cat-file", kind, oid)
        written = _git(target, "hash-object", "-t", kind, "-w", "--stdin", data=raw)
        if written.decode().strip() != oid:
            raise ProjectionError("PROJECTED_GIT_OBJECT_MISMATCH")
    (git_dir / "HEAD").write_text(commit + "\n", encoding="ascii")
    if (_git(target, "rev-parse", "HEAD").decode().strip() != commit
            or _git(target, "rev-parse", "HEAD^{tree}").decode().strip() != tree):
        raise ProjectionError("PROJECTED_GIT_IDENTITY_MISMATCH")
    receipt["status"] = "PROJECTED_VALIDATION_GIT_READY"
    return receipt


if __name__=='__main__':raise SystemExit(main())
