"""Opt-in live Stage 05 acceptance."""

import pytest
from aaa_support import PROFILE, run_suite

pytestmark = pytest.mark.skipif(PROFILE is None, reason="requires explicit owned AAA fixture")


def test_accounting_runtime():
    run_suite("accounting")
