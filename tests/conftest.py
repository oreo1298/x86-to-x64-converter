import shutil

import pytest


def _has_hivex() -> bool:
    try:
        import hivex  # noqa: F401
        return True
    except Exception:
        return False


HAS_HIVEX = _has_hivex()
HAS_NTFS = all(shutil.which(t) for t in ("mkntfs", "wimlib-imagex"))


def pytest_collection_modifyitems(config, items):
    for item in items:
        if "hivex" in item.keywords and not HAS_HIVEX:
            item.add_marker(pytest.mark.skip(reason="python-hivex not available"))
        if "ntfs" in item.keywords and not HAS_NTFS:
            item.add_marker(pytest.mark.skip(reason="mkntfs/wimlib not available"))
