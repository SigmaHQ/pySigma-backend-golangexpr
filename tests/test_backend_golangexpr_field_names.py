import pytest
from sigma.collection import SigmaCollection
from sigma.backends.golangexpr import GolangExprBackend


@pytest.fixture
def golangexpr_backend():
    return GolangExprBackend()


@pytest.mark.parametrize(
    "field,expected",
    [
        ("fieldA", "fieldA"),
        ("field_A1", "field_A1"),
        ("a.b.c", "a?.b?.c"),
        ("field-A", '$env?.["field-A"]'),
        ("field A", '$env?.["field A"]'),
        ("@timestamp", '$env?.["@timestamp"]'),
        ("1field", '$env?.["1field"]'),
        ("in", '$env?.["in"]'),
        ("matches", '$env?.["matches"]'),
        ("nil", '$env?.["nil"]'),
        ("a.b-c", '$env?.["a"]?.["b-c"]'),
        ("a.not.c", '$env?.["a"]?.["not"]?.["c"]'),
        ('we"ird\\', '$env?.["we\\"ird\\\\"]'),
    ],
)
def test_golangexpr_field_name_escaping(golangexpr_backend: GolangExprBackend, field, expected):
    assert golangexpr_backend.escape_and_quote_field(field) == expected


def test_golangexpr_field_name_escaping_in_query(golangexpr_backend: GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    user-agent: null
                    source.ip: null
                condition: sel
        """)
    ) == ['$env?.["user-agent"] == nil and source?.ip == nil']
