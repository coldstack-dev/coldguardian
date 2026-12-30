from pathlib import Path
import re
import tempfile
import unittest

WORKFLOWS = Path(__file__).resolve().parent.parent / '.github' / 'workflows'
PINNED = re.compile(r' *(?:- )?uses: [A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._/-]+)?'
                    r'@[0-9a-f]{40} # v\d+\.\d+\.\d+')
KEY_LINE = re.compile(r'(?P<indent> *)(?P<dash>- )?(?P<key>[A-Za-z0-9_-]+):(?: (?P<value>.*))?')
BLOCK_SCALAR = re.compile(r'[|>][-+]?(?: +#.*)?')
PLAIN_FLOW_SEQUENCE = re.compile(r'\[[A-Za-z0-9._/ ,-]*\]')
UNSAFE_VALUE_START = ('{', '[', '&', '*', '!', '?', '%', '@', '`', '|', '>')
CLOSED_QUOTED = {'"': re.compile(r'"(?:[^"\\]|\\.)*"(?: +#.*)?'), "'": re.compile(r"'(?:[^']|'')*'(?: +#.*)?")}


def value_error(value):
    value = value.strip()
    if value == '{}' or PLAIN_FLOW_SEQUENCE.fullmatch(value) or BLOCK_SCALAR.fullmatch(value):
        return None
    if value.startswith(UNSAFE_VALUE_START):
        return 'flow collection, anchor, alias, tag or unsupported scalar'
    if value[:1] in CLOSED_QUOTED and not CLOSED_QUOTED[value[0]].fullmatch(value):
        return 'quoted scalar must close on the same line'
    return None


def pin_errors(text):
    if bad := re.search(r'[^\x20-\x7e\n]', text):
        return [f'offset {bad.start()}: tab, control or non-ASCII character']
    errors, entries, seen, block_column = [], [], set(), None
    for number, line in enumerate(text.split('\n'), 1):
        indent = len(line) - len(line.lstrip(' '))
        if block_column is not None and (not line.strip() or indent > block_column):
            continue
        block_column = None
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        match = KEY_LINE.fullmatch(line)
        if not match:
            errors.append(f'{number}: not a plain unquoted key line')
            continue
        key, value = match['key'], match['value'] or ''
        column = indent + (2 if match['dash'] else 0)
        if match['dash']:
            entries.append((indent, number))
        if key.lower() == 'uses' and not PINNED.fullmatch(line):
            errors.append(f'{number}: uses must be owner/repo@<40-hex sha> # vX.Y.Z')
        elif problem := value_error(value):
            errors.append(f'{number}: {problem}')
        elif BLOCK_SCALAR.fullmatch(value.strip()):
            block_column = column
        parent = max((n for col, n in entries if col < column), default=0)
        if (parent, key) in seen:
            errors.append(f'{number}: duplicate key {key}')
        seen.add((parent, key))
        entries.append((column, number))
    return errors


def workflow_errors(path):
    return pin_errors(path.read_bytes().decode('utf-8'))


class WorkflowPinTest(unittest.TestCase):
    def test_every_workflow_action_is_sha_pinned(self):
        files = sorted(WORKFLOWS.glob('*.y*ml'))
        if not files:
            self.skipTest('no workflows in this tree')
        for path in files:
            with self.subTest(path=path.name):
                self.assertEqual(workflow_errors(path), [])

    def test_file_check_rejects_carriage_returns(self):
        sha = 'a' * 40
        line = f'steps:\n  - uses: actions/checkout@{sha} # v5.1.0\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ci.yml'
            path.write_bytes(line.encode())
            self.assertEqual(workflow_errors(path), [])
            for newline in (b'\r\n', b'\r'):
                with self.subTest(newline=newline):
                    path.write_bytes(line.encode().replace(b'\n', newline))
                    self.assertNotEqual(workflow_errors(path), [])

    def test_accepts_pinned_steps(self):
        sha = 'a' * 40
        text = (f'on:\n  push:\n    branches: [main]\npermissions: {{}}\njobs:\n  build:\n'
                f'    if: github.event_name != \'pull_request\' || ${{{{ true }}}}\n    steps:\n'
                f'      - uses: actions/checkout@{sha} # v5.1.0\n        with:\n          persist-credentials: false\n'
                f'      # a comment mentioning uses: anything\n'
                f'      - name: Setup\n        uses: github/codeql-action/init@{sha} # v3.2.1\n'
                f'      - name: "Run \\"quoted\\" # tests" # trailing comment\n        env:\n'
                f'          NOTE: \'it\'\'s fine\'\n'
                f'      - run: |\n          echo "- {{uses: x}}"\n            uses: not-a-key@v1\n\n'
                f'      - run: >-\n          folded text\n')
        self.assertEqual(pin_errors(text), [])

    def test_rejects_unpinned_and_evasive_forms(self):
        sha = 'a' * 40
        pin = f'actions/checkout@{sha} # v5.1.0'
        cases = {
            'tag': '  - uses: actions/checkout@v5',
            'branch': '  - uses: actions/checkout@main',
            'short sha': f'  - uses: actions/checkout@{sha[:12]} # v5.1.0',
            'uppercase sha': f'  - uses: actions/checkout@{"A" * 40} # v5.1.0',
            'no tag comment': f'  - uses: actions/checkout@{sha}',
            'partial tag comment': f'  - uses: actions/checkout@{sha} # v5',
            'no space after colon': f'  - uses:{pin}',
            'single quoted key': f"  - 'uses': {pin}",
            'double quoted key': f'  - "uses": {pin}',
            'hex escaped key': '  - "\\x75ses": actions/checkout@v5',
            'unicode escaped key': '  - "\\u0075ses": actions/checkout@v5',
            'escaped key in flow mapping': '  - {"\\x75ses": actions/checkout@v5}',
            'quoted value': f"  - uses: '{pin}'",
            'flow mapping': f'  - {{uses: actions/checkout@{sha}}}',
            'flow mapping value': '  - step: {uses: actions/checkout@v5}',
            'mapping in flow sequence': 'steps: [{uses: actions/checkout@v5}]',
            'uppercase key': f'  - USES: {pin}',
            'mixed case key': f'  - Uses: {pin}',
            'folded': f'  - uses: >-\n      actions/checkout@{sha}',
            'literal': f'  - uses: |\n      actions/checkout@{sha}',
            'empty value': f'  - uses:\n      actions/checkout@{sha}',
            'block scalar does not hide sibling': f'  - run: |\n    uses: actions/checkout@v5',
            'indentation indicator': '  - run: |2\n      uses: actions/checkout@v5',
            'explicit key': '  - ? uses\n    : actions/checkout@v5',
            'explicit key line': '? uses\n: actions/checkout@v5',
            'anchor': f'  - uses: &pin {pin}',
            'alias': '  - uses: *pin',
            'alias value': '  - step: *pin',
            'merge key': '  - <<: *step',
            'yaml tag': '  - uses: !!str actions/checkout@v5',
            'tab': f'  - uses:\t{pin}',
            'non-ascii': f'  - usés: {pin}',
            'fullwidth key': f'  - ｕses: {pin}',
            'carriage return': f'  - name: x\r  - uses: actions/checkout@v5',
            'document marker': f'---\n  - uses: {pin}',
            'duplicate key': f'  - uses: {pin}\n    uses: evil/action@{sha} # v1.0.0',
            'duplicate after nested list': (f'  - name: x\n    uses: {pin}\n'
                                            f'    with:\n      args: [y]\n    uses: evil/action@{sha} # v1.0.0'),
            'unclosed double quote': '  - name: "open',
            'unclosed single quote': "  - name: 'open",
            'escaped closing quote': '  - name: "open\\"',
            'content after closing quote': '  - name: "closed" trailing',
            'multi-line double quote hides uses': '  - name: "x\n  run: |\n      y"\n    uses: actions/checkout@v5',
            'multi-line single quote hides uses': "  - name: 'x\n  run: |\n      y'\n    uses: actions/checkout@v5",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertNotEqual(pin_errors('steps:\n' + text + '\n'), [])


if __name__ == '__main__':
    unittest.main()
