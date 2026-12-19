#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Antelox <anteloxrce@gmail.com>
# SPDX-License-Identifier: BSD-3

# Runs the cstest yaml test cases of a single yaml test file.
# All files and directories passed to pytest on the command line are
# searched recursively for yaml test files.

import pytest

from conftest import iter_yaml_file_results


def test_yaml(cstest_file):
    """Runs all test cases of a yaml test file. Files below a 'negative'
    directory are expected to fail: an unexpected pass fails the run."""
    results = list(iter_yaml_file_results(cstest_file))
    if "negative" in cstest_file.parts:
        if not results:
            pytest.skip("no runnable test cases")
        unexpected = [label for label, errors in results if not errors]
        if unexpected:
            pytest.fail(
                "Unexpected pass in negative test file "
                f"{cstest_file}: {', '.join(unexpected)}"
            )
        pytest.xfail(f"expected failures in {cstest_file.name}")
    errors = [
        f"{label}: {error}" for label, case_errors in results for error in case_errors
    ]
    assert errors == [], "\n".join(errors)
