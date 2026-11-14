"""
Master Test Runner for ComplyGuard AI
Executes all unit, integration, and security test suites.
"""
import unittest
import sys
import os

if __name__ == "__main__":
    test_dir = os.path.dirname(__file__)
    print("=" * 70)
    print("  COMPLYGUARD AI - AUTOMATED TEST SUITE")
    print("  Scope: backend unit, persistence, security, and API workflow tests")
    print("=" * 70)

    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=test_dir, pattern="test_*.py")

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("=" * 70)
    if result.wasSuccessful():
        print(f"  ALL {result.testsRun} TESTS PASSED SUCCESSFULLY! (0 Failures, 0 Errors)")
        print("  Unit test result: PASS (does not certify production readiness)")
        print("=" * 70)
        sys.exit(0)
    else:
        print(f"  TEST FAILURES: {len(result.failures)}, ERRORS: {len(result.errors)}")
        print("=" * 70)
        sys.exit(1)
