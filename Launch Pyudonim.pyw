"""Pyudonim Windows launcher; never write bytecode caches on launch."""

import sys

sys.dont_write_bytecode = True

from pseudonym.gui import main

raise SystemExit(main())
