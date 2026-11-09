#!/usr/bin/env python3
"""Check core vectors against an immutable BSP archive, never its working tree.

Usage: python3 check-bsp-parity.py /scratch/bsp/scripts/release
No third-party Python dependencies. BSP revision is recorded by the caller.
"""
import ast
import base64
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest

root = Path(sys.argv[1]).resolve()
spec = importlib.util.spec_from_file_location('statement', root / 'board_statement.py')
statement = importlib.util.module_from_spec(spec)
spec.loader.exec_module(statement)
here = Path(__file__).resolve().parent
for name in ('board-artifact.json', 'board-artifact-v2.json'):
    vector = json.loads((here / name).read_text())
    raw = vector['statement'].encode('ascii')
    assert statement.from_artifact(vector['artifact']) == raw, name
    assert statement.from_artifact(statement.parse(raw)) == raw, name

# Execute the BSP's exact frozen v2 artifact and vector/strictness methods,
# without loading its GPG fixtures, publisher, environment or working files.
source = ast.parse((root / 'test-board-boot-signature.py').read_text())
cls = next(n for n in source.body if isinstance(n, ast.ClassDef) and n.name == 'BoardBootTests')
methods = [n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name in
           ('artifact', 'test_v2_exact_vector_and_strictness')]
assert len(methods) == 2
probe = ast.ClassDef(name='BSPVector', bases=[ast.Attribute(value=ast.Name(id='unittest', ctx=ast.Load()), attr='TestCase', ctx=ast.Load())], keywords=[], body=methods, decorator_list=[])
namespace = dict(unittest=unittest, statement=statement)
exec(compile(ast.fix_missing_locations(ast.Module(body=[probe], type_ignores=[])), str(root / 'test-board-boot-signature.py'), 'exec'), namespace)
case = namespace['BSPVector']('test_v2_exact_vector_and_strictness')
case.test_v2_exact_vector_and_strictness()
core = json.loads((here / 'board-artifact-v2.json').read_text())
assert statement.from_artifact(case.artifact()) == core['statement'].encode('ascii')
# Independently verify the Go-generated fixed Ed25519 vector with OpenSSL.
# DER SubjectPublicKeyInfo prefix for Ed25519 (RFC 8410), followed by raw key.
with tempfile.TemporaryDirectory(prefix='board-vector-') as directory:
    work = Path(directory)
    public = base64.b64decode(core['public_key'], validate=True)
    assert len(public) == 32
    (work / 'public.der').write_bytes(bytes.fromhex('302a300506032b6570032100') + public)
    (work / 'statement').write_bytes(statement.from_artifact(core['artifact']))
    (work / 'signature').write_bytes(base64.b64decode(core['artifact']['signature'], validate=True))
    command = [os.environ.get('OPENSSL', 'openssl'), 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER',
               '-inkey', str(work / 'public.der'), '-rawin', '-in', str(work / 'statement'),
               '-sigfile', str(work / 'signature')]
    result = subprocess.run(command, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    (work / 'statement').write_bytes(core['statement'].encode('ascii').replace(b'boot_sig_size=310', b'boot_sig_size=311'))
    assert subprocess.run(command, capture_output=True, timeout=30).returncode != 0
assert statement.MAX_DTB == 4 * 1024 * 1024
for size in (1, 65536):
    statement.validate_boot_signature(dict(sha256='c' * 64, size=size))
for size in (0, -1, 65537):
    try:
        statement.validate_boot_signature(dict(sha256='c' * 64, size=size))
    except ValueError:
        pass
    else:
        raise AssertionError('BSP signature bound drift')
print('PASS: core v1/v2 bytes, BSP exact v2 vector/strictness, OpenSSL Ed25519 acceptance/tamper rejection, 4 MiB DTB and 65536-byte signature bounds')
