"""Isolated discovery: load BOTH notice test modules and run them in one unittest pass.

Run as `python -I -X utf8 .github/scripts/tests/notice_tests` by the license action. The broad
`unittest discover -s .github/scripts/tests` of the workflows collects the same modules too, so an
ordinary run executes them twice; they need no cargo and take about a second.
"""

import importlib.util
import sys
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
MODULES = ("test_notices", "test_notice_products")


def load(name):
    spec = importlib.util.spec_from_file_location("notice_tests_" + name, PACKAGE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite(loader.loadTestsFromModule(load(name)) for name in MODULES)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
