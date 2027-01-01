"""A private key given to a tool by mistake as an argument: exit 2, before anything is read or written, and it is not repeated."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nucleo_arguments import KEY_AS_ARGUMENT, private_keys  # noqa: E402


def no_private_key():
    if private_keys(sys.argv[1:]):
        print(KEY_AS_ARGUMENT, file=sys.stderr)
        sys.exit(2)
