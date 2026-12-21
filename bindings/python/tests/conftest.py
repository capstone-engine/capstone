# SPDX-FileCopyrightText: 2026 Antelox <anteloxrce@gmail.com>
# SPDX-License-Identifier: BSD-3

# Typing for Python3.8
from __future__ import annotations

from pathlib import Path

import pytest

from cstest.cstest import TestFile


def iter_yaml_file_results(ypath: Path):
    """Runs all non-skipped test cases of a yaml test file.

    Yields (label, errors) tuples, one per test case. If the file can't
    be parsed a single (file name, errors) entry is yielded instead."""
    try:
        test_file = TestFile(ypath)
    except Exception as e:
        yield ypath.name, [str(e)]
        return
    for i, tc in enumerate(test_file.test_cases):
        if tc.skip:
            continue
        name = tc.name or f"test_case_{i}"
        yield name, tc.check()


def find_yaml_files(paths) -> list[Path]:
    """Finds all yaml test files below the given files or directories."""
    yaml_files = []
    for path in paths:
        path = Path(path)
        if path.suffix in (".yaml", ".yml"):
            yaml_files.append(path)
        elif path.is_dir():
            for suffix in ("*.yaml", "*.yml"):
                yaml_files.extend(path.rglob(suffix))
    return yaml_files


def pytest_addoption(parser):
    parser.addini(
        "cstest_yaml_dirs",
        "Default directories searched recursively for cstest yaml test files.",
        type="paths",
        default=[],
    )


@pytest.fixture
def cstest_file(request):
    """A yaml cstest test file."""
    return request.param


def pytest_generate_tests(metafunc):
    """Parametrizes tests using the 'cstest_file' fixture with one test
    per yaml test file. The yaml files are searched in all files and
    directories passed on the command line. If none are given, the
    'cstest_yaml_dirs' ini option is used instead."""
    if "cstest_file" not in metafunc.fixturenames:
        return
    yaml_files = find_yaml_files(metafunc.config.args)
    if not yaml_files:
        yaml_files = find_yaml_files(metafunc.config.getini("cstest_yaml_dirs"))
    params = [
        pytest.param(ypath, id=ypath.as_posix()) for ypath in sorted(set(yaml_files))
    ]
    metafunc.parametrize("cstest_file", params, indirect=True)
