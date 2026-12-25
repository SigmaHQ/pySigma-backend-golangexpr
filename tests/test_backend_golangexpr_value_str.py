import pytest
from sigma.backends.golangexpr import GolangExprBackend
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaValueError
from sigma.types import SigmaString


@pytest.fixture
def golangexpr_backend():
    return GolangExprBackend()


@pytest.mark.parametrize(
    "attribute,value",
    [("wildcard_multi", "foo*bar"), ("wildcard_single", "foo?bar")],
)
def test_golangexpr_value_str_missing_wildcard(golangexpr_backend: GolangExprBackend, attribute, value):
    """A missing wildcard replacement raises SigmaValueError (previously a NameError)."""
    setattr(golangexpr_backend, attribute, None)
    with pytest.raises(SigmaValueError, match="wildcard not specified"):
        golangexpr_backend.convert_value_str(SigmaString(value), ConversionState())
