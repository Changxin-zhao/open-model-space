#!/usr/bin/python3
"""Restricted SSH entry point. Root installs this, not the workflow."""
import os
import re
import sys


def main():
    command = os.environ.get('SSH_ORIGINAL_COMMAND', '')
    match = re.fullmatch(r'deploy ([0-9a-f]{40})', command)
    if not match:
        print('Only deploy <40-character lowercase main commit SHA> is permitted.', file=sys.stderr)
        return 64
    os.execve('/usr/bin/sudo', ['sudo', '-n', '/usr/local/sbin/oms-auto-deploy', match[1]],
              {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})


if __name__ == '__main__':
    sys.exit(main())
