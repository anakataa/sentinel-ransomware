"""PyInstaller entry point for the windowed desktop client, `Sentinel.exe`.

Same program as `sentinel client`. `_mock` is passed through because the demo
runs the bundled simulator by starting this executable again.
"""

import sys

from sentinel.__main__ import main

if __name__ == "__main__":
    args = sys.argv[1:]
    sys.exit(main(args if args[:1] == ["_mock"] else ["client", *args]))
