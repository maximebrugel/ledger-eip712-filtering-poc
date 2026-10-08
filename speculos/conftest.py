# The ragger fixtures (--device option, backend / navigator /
# scenario_navigator) come from ragger's base conftest, registered here
# exactly like in app-ethereum's own test suite (tests/ragger/conftest.py).
from ragger.conftest import configuration  # noqa: F401

pytest_plugins = ("ragger.conftest.base_conftest", )
