import pytest
from sigma.collection import SigmaCollection
from sigma.backends.golangexpr import GolangExprBackend
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.processing.resolver import ProcessingPipelineResolver
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError

@pytest.fixture
def golangexpr_backend():
    return GolangExprBackend()

def test_golangexpr_and_expression1(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test 
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection:
                   ServiceFileName|contains|all:
                        - '"set'
                        - '-f'
                condition: selection
        """)
    ) == [r'lower(string(ServiceFileName ?? "")) contains lower("\"set") and lower(string(ServiceFileName ?? "")) contains lower("-f")']

def test_golangexpr_and_expression2(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test 
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA: valueA
                    fieldB: valueB
                condition: sel
        """)
    ) == ['lower(string(fieldA ?? "")) == lower("valueA") and lower(string(fieldB ?? "")) == lower("valueB")']

def test_golangexpr_or_expression(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA
                sel2:
                    fieldB: valueB
                condition: 1 of sel*
        """)
    ) == ['lower(string(fieldA ?? "")) == lower("valueA") or lower(string(fieldB ?? "")) == lower("valueB")']

def test_golangexpr_and_or_expression(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA1
                        - valueA2
                    fieldB:
                        - valueB1
                        - valueB2
                condition: sel
        """)
    ) == ['(lower(string(fieldA ?? "")) == lower("valueA1") or lower(string(fieldA ?? "")) == lower("valueA2")) and (lower(string(fieldB ?? "")) == lower("valueB1") or lower(string(fieldB ?? "")) == lower("valueB2"))']

def test_golangexpr_or_and_expression(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA: valueA1
                    fieldB: valueB1
                sel2:
                    fieldA: valueA2
                    fieldB: valueB2
                condition: 1 of sel*
        """)
    ) == ['lower(string(fieldA ?? "")) == lower("valueA1") and lower(string(fieldB ?? "")) == lower("valueB1") or lower(string(fieldA ?? "")) == lower("valueA2") and lower(string(fieldB ?? "")) == lower("valueB2")']

def test_golangexpr_in_expression1(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - valueA
                        - valueB
                        - valueC*
                condition: sel
        """)
    ) == ['lower(string(fieldA ?? "")) == lower("valueA") or lower(string(fieldA ?? "")) == lower("valueB") or lower(string(fieldA ?? "")) startsWith lower("valueC")']

def test_golangexpr_regex_query1(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """)
    ) == ['string(fieldA ?? "") matches "foo.*bar" and lower(string(fieldB ?? "")) == lower("foo")']

def test_golangexpr_cidr_query(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field|cidr: 192.168.0.0/16
                condition: sel
        """)
    ) == ['lower(string(field ?? "")) startsWith lower("192.168.")']

def test_golangexpr_win_path_backslash_1(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                condition: selection
                selection:
                    LocalName|contains:
                    - 'C:\Users\Public\'
        """)
    ) == [r'lower(string(LocalName ?? "")) contains lower("C:\\Users\\Public\\")']

def test_golangexpr_win_path_backslash_2(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection_img:
                    - Image|endswith: '\certoc.exe'
                    - OriginalFileName: 'CertOC.exe'
                selection_cli:
                    CommandLine|contains|windash: ' -LoadDLL '
                condition: all of selection_*
        """)
    ) == [r'(lower(string(Image ?? "")) endsWith lower("\\certoc.exe") or lower(string(OriginalFileName ?? "")) == lower("CertOC.exe")) and (lower(string(CommandLine ?? "")) contains lower(" -LoadDLL ") or lower(string(CommandLine ?? "")) contains lower(" /LoadDLL ") or lower(string(CommandLine ?? "")) contains lower(" –LoadDLL ") or lower(string(CommandLine ?? "")) contains lower(" —LoadDLL ") or lower(string(CommandLine ?? "")) contains lower(" ―LoadDLL "))']

def test_golangexpr_in_expression2(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA:
                        - 'valueA'
                        - 'valueB'
                        - 'valueC*'
                        - 'val*ue'
                        - '*value'
                condition: sel
        """)
    ) == ['lower(string(fieldA ?? "")) == lower("valueA") or lower(string(fieldA ?? "")) == lower("valueB") or lower(string(fieldA ?? "")) startsWith lower("valueC") or string(fieldA ?? "") matches "(?is)^val.*ue$" or lower(string(fieldA ?? "")) endsWith lower("value")']

def test_golangexpr_regex_query2(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: foo.*bar
                    fieldB: foo
                condition: sel
        """)
    ) == ['string(fieldA ?? "") matches "foo.*bar" and lower(string(fieldB ?? "")) == lower("foo")']

def test_golangexpr_regex_query3(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: 'foo.*bar\w'
                condition: sel
        """)
    ) == [r'string(fieldA ?? "") matches "foo.*bar\\w"']

def test_golangexpr_regex_query4(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: 'foo.*bar\w"'
                condition: sel
        """)
    ) == [r'string(fieldA ?? "") matches "foo.*bar\\w\""']

def test_golangexpr_regex_query5(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: 'foo.*bar\[[az]'
                condition: sel
        """)
    ) == [r'string(fieldA ?? "") matches "foo.*bar\\[[az]"']

def test_golangexpr_regex_query6(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: 'foo.*bar"'
                condition: sel
        """)
    ) == [r'string(fieldA ?? "") matches "foo.*bar\""']

def test_golangexpr_regex_query_caseinsensitive(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|re: (?i)foo.*bar
                    fieldB: foo
                condition: sel
        """)
    ) == ['string(fieldA ?? "") matches "(?i)foo.*bar" and lower(string(fieldB ?? "")) == lower("foo")']

def test_golangexpr_startendsWith_and_endswith_query(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    fieldA|startswith: foo
                    fieldB|endswith: bar
                condition: sel
        """)
    ) == ['lower(string(fieldA ?? "")) startsWith lower("foo") and lower(string(fieldB ?? "")) endsWith lower("bar")']

def test_golangexpr_startendsWith_and_not_endswith_query(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    fieldA|startswith: foo
                sel2:
                    fieldB|endswith: bar
                condition: sel1 and not sel2
        """)
    ) == ['lower(string(fieldA ?? "")) startsWith lower("foo") and not (lower(string(fieldB ?? "")) endsWith lower("bar"))']

def test_golangexpr_contains_or_query(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:    
                selection:       
                   greeting|contains: 
                     - 'hello!'
                     - 'hi there!'
                     - 'hiya'
                condition: selection
        """)
    ) == ['lower(string(greeting ?? "")) contains lower("hello!") or lower(string(greeting ?? "")) contains lower("hi there!") or lower(string(greeting ?? "")) contains lower("hiya")']

def test_golangexpr_complex_query(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                selection:
                    IntegrityLevel: System
                    User|contains:
                        - 'AUTHORI'
                        - 'AUTORI'
                selection_special:
                    - Image|endswith:
                        - '\calc.exe'
                        - '\wscript.exe'
                    - CommandLine|contains:
                        - ' -NoP '
                        - ' -W Hidden '
                condition: all of selection*
        """)
    ) == [r'lower(string(IntegrityLevel ?? "")) == lower("System") and (lower(string(User ?? "")) contains lower("AUTHORI") or lower(string(User ?? "")) contains lower("AUTORI")) and (lower(string(Image ?? "")) endsWith lower("\\calc.exe") or lower(string(Image ?? "")) endsWith lower("\\wscript.exe") or lower(string(CommandLine ?? "")) contains lower(" -NoP ") or lower(string(CommandLine ?? "")) contains lower(" -W Hidden "))']

def test_golangexpr_special_values_query(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml(r"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel:
                    field: 'foo\nbar'
                condition: sel
        """)
    ) == [r'lower(string(field ?? "")) == lower("foo\\nbar")']

def test_golangexpr_contains_all(golangexpr_backend : GolangExprBackend):
    assert golangexpr_backend.convert(
        SigmaCollection.from_yaml("""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                sel1:
                    field|contains|all: 
                        - value1
                        - value2
                sel2:
                    field|contains: 
                        - value1
                        - value2
                condition: all of sel*
        """)
    ) == ['lower(string(field ?? "")) contains lower("value1") and lower(string(field ?? "")) contains lower("value2") and (lower(string(field ?? "")) contains lower("value1") or lower(string(field ?? "")) contains lower("value2"))']

@pytest.mark.parametrize(
    "keywords",
    [
        "- foo",
        "- 123",
        "'|re': 'foo.*bar'",
    ],
    ids=["string", "number", "regex"],
)
def test_golangexpr_keywords_unsupported(golangexpr_backend : GolangExprBackend, keywords):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Keyword detections"):
        golangexpr_backend.convert(
            SigmaCollection.from_yaml(f"""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    keywords:
                        {keywords}
                    condition: keywords
            """)
        )

def test_golangexpr_keywords_with_field_unsupported(golangexpr_backend : GolangExprBackend):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Keyword detections"):
        golangexpr_backend.convert(
            SigmaCollection.from_yaml("""
                title: Test
                status: test
                logsource:
                    category: test_category
                    product: test_product
                detection:
                    sel:
                        fieldA: valueA
                    keywords:
                        - foo
                    condition: sel and keywords
            """)
        )

def test_golangexpr_FieldChain():
    piperesolver = ProcessingPipelineResolver()
    piperesolver.add_pipeline_class(ecs_windows())  
    combined_pipeline = piperesolver.resolve(piperesolver.pipelines)
    assert GolangExprBackend(combined_pipeline).convert(
        SigmaCollection.from_yaml(r"""
            title: Test 
            status: test
            logsource:
                product: windows
                service: security
            detection:
                selection:
                   CommandLine|contains|all:
                        - '"set'
                        - '-f'
                condition: selection
        """)
    ) == [r'lower(string(winlog?.channel ?? "")) == lower("Security") and lower(string(process?.command_line ?? "")) contains lower("\"set") and lower(string(process?.command_line ?? "")) contains lower("-f")']

# NOT POSSIBLE IN Expr
def _convert_detection(backend : GolangExprBackend, detection : str):
    return backend.convert(
        SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
{detection}
        """)
    )

def test_golangexpr_wildcard_anchored_case_insensitive(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA: 'va?ue.*x'
                condition: sel
    """) == [r'string(fieldA ?? "") matches "(?is)^va.ue\\..*x$"']

def test_golangexpr_cased_equals(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA|cased: 'Value'
                condition: sel
    """) == ['fieldA == "Value"']

def test_golangexpr_cased_startswith(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA|cased|startswith: 'Val'
                condition: sel
    """) == ['string(fieldA ?? "") startsWith "Val"']

def test_golangexpr_cased_endswith(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA|cased|endswith: 'Lue'
                condition: sel
    """) == ['string(fieldA ?? "") endsWith "Lue"']

def test_golangexpr_cased_contains(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA|cased|contains: 'aLu'
                condition: sel
    """) == ['string(fieldA ?? "") contains "aLu"']

def test_golangexpr_cased_wildcard(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA|cased: 'V*l?e'
                condition: sel
    """) == ['string(fieldA ?? "") matches "(?s)^V.*l.e$"']

def test_golangexpr_cased_contains_with_inner_wildcard(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA|cased|contains: 'a*u'
                condition: sel
    """) == ['string(fieldA ?? "") matches "(?s)^.*a.*u.*$"']

def test_golangexpr_cased_not_contains(golangexpr_backend : GolangExprBackend):
    assert _convert_detection(golangexpr_backend, """
                sel:
                    fieldA: 'foo'
                filter:
                    fieldB|cased|contains: 'Bar'
                condition: sel and not filter
    """) == ['lower(string(fieldA ?? "")) == lower("foo") and not (string(fieldB ?? "") contains "Bar")']

# def test_golangexpr_field_name_with_whitespace(golangexpr_backend : GolangExprBackend):
#     assert golangexpr_backend.convert(
#         SigmaCollection.from_yaml("""
#             title: Test
#             status: test
#             logsource:
#                 category: test_category
#                 product: test_product
#             detection:
#                 sel:
#                     field name: value
#                 condition: sel
#         """)
#     ) == ['<insert expected result here>']