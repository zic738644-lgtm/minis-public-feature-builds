"""Check the pinned recorder in the OUTER build checkout; never run the driver."""
import ast
import hashlib
import json
from pathlib import Path
import sys

if len(sys.argv) != 2:
    raise SystemExit('usage: test_python_guest_paths.py <build-checkout-root>')
ROOT = Path(sys.argv[1]).resolve()
INPUTS = {
    'scripts/r73_record_driver.py': '881a5c539697b5d5fcc97fec832c080786070dc6dab8763823107c182c687623',
    'scripts/r73-aot-targets.json': '816ecb2e61b84714ca6e0958cda3d5ee2cde78589a55abc047359a869fa070c5',
    'scripts/r73-apk-lock.json': '94185ffa7f02a12253b6bc2398dc4faddd09b77aefe6eb1c6f0705f422972805',
}
raws = {}
for rel, expected in INPUTS.items():
    path = ROOT / rel
    if path.is_symlink() or not path.is_file():
        raise SystemExit('PINNED_SOURCE_INPUT_MISSING:' + rel)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise SystemExit('PINNED_SOURCE_SHA_MISMATCH:' + rel)
    raws[rel] = raw
source = raws['scripts/r73_record_driver.py'].decode('utf-8')
if source.count("['/usr/bin/python3','/tmp/r73/") != 5:
    raise SystemExit('EXPECTED_FIVE_ABSOLUTE_PYTHON_COMMANDS')
if "['python3','/tmp/r73/" in source:
    raise SystemExit('RELATIVE_PYTHON_GUEST_COMMAND_REMAINS')
# Only evaluate fixture(), never import the driver's module-level or main code.
tree = ast.parse(source)
functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'fixture']
if len(functions) != 1 or functions[0].decorator_list:
    raise SystemExit('FIXTURE_FUNCTION_SHAPE_CHANGED')
namespace = {}
exec(compile(ast.Module(body=functions, type_ignores=[]), '<pinned-fixture-only>', 'exec'), namespace)
rows = json.loads(raws['scripts/r73-aot-targets.json'])['images']
if len(rows) != 25:
    raise SystemExit('TARGET_COUNT_CHANGED')
expected_names = {'Python', 'Pillow', 'libwebp', 'libjpeg-turbo', 'NumPy', 'zlib', 'SQLite',
                  'OpenSSL libcrypto', 'OpenSSL libssl', 'Python json', 'Python hashlib',
                  'Python blake2', 'Python struct', 'Python datetime', 'Python binascii',
                  'Python math', 'Python zlib', 'Python socket', 'Python select'}
python_names = []
for row in rows:
    argv, marker = namespace['fixture'](row)
    if not argv or not isinstance(argv[0], str) or not argv[0].startswith('/'):
        raise SystemExit('NON_ABSOLUTE_FIXTURE_COMMAND:' + row['name'])
    if row['name'] in expected_names:
        if argv[0] != '/usr/bin/python3':
            raise SystemExit('PYTHON_TARGET_NOT_ABSOLUTE:' + row['name'])
        if marker not in ('python', 'imaging', 'numpy', 'sqlite', 'tls'):
            raise SystemExit('UNEXPECTED_PYTHON_FIXTURE_MARKER:' + row['name'])
        python_names.append(row['name'])
if len(python_names) != 19 or set(python_names) != expected_names:
    raise SystemExit('PYTHON_TARGET_SET_CHANGED')
packages = json.loads(raws['scripts/r73-apk-lock.json'])['packages']
if not any(x.get('name') == 'python3' and x.get('filename') == 'python3-3.12.16-r0.apk'
           and x.get('sha256') == '778f9105e454ebc60c3078a3ae59acfdd263615a6948090cb75b06ea088a7add'
           for x in packages):
    raise SystemExit('LOCKED_PYTHON_PACKAGE_NOT_FOUND')
print(json.dumps({'status': 'PASS_R73_GUEST_PYTHON_ABSOLUTE_PATHS', 'target_count': 25,
                  'python_targets': 19, 'checked_root': 'outer-build-checkout',
                  'driver_not_executed': True, 'guest_runtime': 'NOT_RUN'}, sort_keys=True))
