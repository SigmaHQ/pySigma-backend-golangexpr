import pytest
from sigma.collection import SigmaCollection
from sigma.backends.golangexpr import GolangExprBackend


@pytest.fixture
def golangexpr_backend():
    return GolangExprBackend()


def convert_exists(backend: GolangExprBackend, field: str, exists: bool) -> str:
    return backend.convert(
        SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    '{field}|exists': {str(exists).lower()}
                condition: sel
        """)
    )


@pytest.mark.parametrize(
    "field,expected",
    [
        ("fieldA", '"fieldA" in $env'),
        ("field-A", '"field-A" in $env'),
        ("a.b.c", '"c" in ($env?.["a"]?.["b"] ?? {})'),
    ],
)
def test_golangexpr_field_exists(golangexpr_backend: GolangExprBackend, field, expected):
    assert convert_exists(golangexpr_backend, field, True) == [expected]


@pytest.mark.parametrize(
    "field,expected",
    [
        ("fieldA", 'not ("fieldA" in $env)'),
        ("a.b", 'not ("b" in ($env?.["a"] ?? {}))'),
    ],
)
def test_golangexpr_field_not_exists(golangexpr_backend: GolangExprBackend, field, expected):
    assert convert_exists(golangexpr_backend, field, False) == [expected]


def test_golangexpr_field_exists_quoting(golangexpr_backend: GolangExprBackend):
    assert golangexpr_backend._field_exists_placeholders(
        'a"b\\c'
    ) == {"name": '"a\\"b\\\\c"', "parent": "$env"}
