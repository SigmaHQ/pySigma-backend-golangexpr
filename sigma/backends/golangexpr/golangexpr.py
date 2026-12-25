from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaValueError
from sigma.rule import SigmaRule
from sigma.conversion.base import TextQueryBackend
from sigma.conditions import ConditionItem, ConditionAND, ConditionOR, ConditionNOT
from sigma.types import SigmaCompareExpression, SigmaRegularExpression, SigmaRegularExpressionFlag
import re
from sigma.types import SigmaString, SpecialChars
from sigma.conversion.deferred import DeferredQueryExpression
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.conditions import (
    ConditionItem,
    ConditionOR,
    ConditionAND,
    ConditionNOT,
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
)
from typing import ClassVar, Dict, Tuple, Pattern, List, Any, Optional, Union

class GolangExprBackend(TextQueryBackend):
    """Golang Expr backend."""
    # Operator precedence: tuple of Condition{AND,OR,NOT} in order of precedence.
    # The backend generates grouping if required
    name : ClassVar[str] = "Golang Expr backend"
    formats : Dict[str, str] = {
        "default": "Plain Golang Expr queries",
        
    }
    requires_pipeline : bool = False            # TODO: does the backend requires that a processing pipeline is provided? This information can be used by user interface programs like Sigma CLI to warn users about inappropriate usage of the backend.

    precedence : ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (ConditionNOT, ConditionAND, ConditionOR)
    group_expression : ClassVar[str] = "({expr})"   # Expression for precedence override grouping as format string with {expr} placeholder

    # Generated query tokens
    token_separator : str = " "     # separator inserted between all boolean operators
    or_token : ClassVar[str] = "or"
    and_token : ClassVar[str] = "and"
    not_token : ClassVar[str] = "not"
    eq_token : ClassVar[str] = " == "  # Token inserted between field and value (without separator)
    # Sigma string matching is case-insensitive by default. Field values are converted with
    # string(... ?? "") before lower() or matches is applied, so missing (nil) or non-string
    # values don't abort the evaluation of the whole expression.
    eq_expression: ClassVar[str] = (
        'lower(string({field} ?? "")){backend.eq_token}lower({value})'  # Expression for field = value
    )

    # String output
    ## Fields
    ### Quoting
    field_quote : None #ClassVar[str] = "'"                               # Character used to quote field characters if field_quote_pattern matches (or not, depending on field_quote_pattern_negation). No field name quoting is done if not set.
    field_quote_pattern : ClassVar[Pattern] = re.compile("^\\w+$")   # Quote field names if this pattern (doesn't) matches, depending on field_quote_pattern_negation. Field name is always quoted if pattern is not set.
    field_quote_pattern_negation : ClassVar[bool] = True            # Negate field_quote_pattern result. Field name is quoted if pattern doesn't matches if set to True (default).

    ### Escaping
    # CAUTION: the following could be considered as a slightly hacky solution
    # but since expr does not allow any "special" chars in its field names 
    # absuing the escaping to add `?` to any `.` (https://expr-lang.org/docs/language-definition#optional-chaining) seems reasonable
    field_escape : ClassVar[str] = "?"               # Character to escape particular parts defined in field_escape_pattern.
    field_escape_quote : ClassVar[bool] = True        # Escape quote string defined in field_quote
    field_escape_pattern : ClassVar[Pattern] = re.compile(r"\.")   # All matches of this pattern are prepended with the string contained in field_escape.

    # Field name segments that can't be written as plain identifier, because they contain other
    # characters (e.g. -, space or @) or are keywords of the expr language, are accessed as
    # $env?.["segment"] instead (see escape_and_quote_field).
    expr_identifier_pattern : ClassVar[Pattern] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    expr_keywords : ClassVar[frozenset] = frozenset({
        "and", "or", "not", "in", "matches", "contains", "startsWith", "endsWith",
        "let", "if", "else", "true", "false", "nil",
    })

    def escape_and_quote_field(self, field_name: str) -> str:
        segments = field_name.split(".")
        if all(
            self.expr_identifier_pattern.match(segment) and segment not in self.expr_keywords
            for segment in segments
        ):  # plain identifiers: a?.b
            return super().escape_and_quote_field(field_name)
        # otherwise every segment is accessed by its name as string literal: $env?.["a"]?.["b-c"]
        return "$env" + "".join(
            '?.["' + segment.replace("\\", "\\\\").replace('"', '\\"') + '"]'
            for segment in segments
        )

    ## Values
    str_quote       : ClassVar[str] = '"'     # string quoting character (added as escaping character)
    escape_char     : ClassVar[str] = "\\"    # Escaping character for special characrers inside string
    wildcard_multi  : ClassVar[str] = ".*"    # Character used as multi-character wildcard
    wildcard_single : ClassVar[str] = "."     # Character used as single-character wildcard
    add_escaped     : ClassVar[str] = "\"\\"    # Characters quoted in addition to wildcards and string quote
    filter_chars    : ClassVar[str] = ""      # Characters filtered
    bool_values     : ClassVar[Dict[bool, str]] = {   # Values to which boolean values are mapped.
        True: "true",
        False: "false",
    }

    # String matching operators. if none is appropriate eq_token is used.
    startswith_expression : ClassVar[str] = 'lower(string({field} ?? "")) startsWith lower({value})'
    endswith_expression   : ClassVar[str] = 'lower(string({field} ?? "")) endsWith lower({value})'
    contains_expression   : ClassVar[str] = 'lower(string({field} ?? "")) contains lower({value})'
    # Special expression if wildcards can't be matched with the eq_token operator. Anchored, because
    # Sigma wildcard values must match the whole field value, and case-insensitive like all other
    # string matches. (?s) lets the * wildcard match line breaks.
    wildcard_match_expression : ClassVar[str] = 'string({field} ?? "") matches "(?is)^{regex}$"'
    # Same for case-sensitive (|cased) values with wildcards (not a pySigma base class setting).
    case_sensitive_wildcard_match_expression : ClassVar[str] = 'string({field} ?? "") matches "(?s)^{regex}$"'

    # Regular expressions
    # Regular expression query as format string with placeholders {field}, {regex}, {flag_x} where x
    # is one of the flags shortcuts supported by Sigma (currently i, m and s) and refers to the
    # token stored in the class variable re_flags.
    re_expression : ClassVar[str] = 'string({field} ?? "") matches "{regex}"'
    re_escape_char : ClassVar[str] = "\\"               # Character used for escaping in regular expressions
    re_escape : ClassVar[Tuple[str]] = ("\"")               # List of strings that are escaped
    re_escape_escape_char : bool = True                 # If True, the escape character is also escaped
    re_flag_prefix : bool = True                        # If True, the flags are prepended as (?x) group at the beginning of the regular expression, e.g. (?i). If this is not supported by the target, it should be set to False.
    # Mapping from SigmaRegularExpressionFlag values to static string templates that are used in
    # flag_x placeholders in re_expression template.
    # By default, i, m and s are defined. If a flag is not supported by the target query language,
    # remove it from re_flags or don't define it to ensure proper error handling in case of appearance.
    re_flags : Dict[SigmaRegularExpressionFlag, str] = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE : "m",
        SigmaRegularExpressionFlag.DOTALL    : "s",
    }

    # Case sensitive string matching expression. String is quoted/escaped like a normal string.
    # Placeholders {field} and {value} are replaced with field name and quoted/escaped string.
    case_sensitive_match_expression : ClassVar[str] = "{field} == {value}"
    # Case sensitive string matching operators similar to standard string matching. If not provided,
    # case_sensitive_match_expression is used.
    case_sensitive_startswith_expression : ClassVar[str] = 'string({field} ?? "") startsWith {value}'
    case_sensitive_endswith_expression   : ClassVar[str] = 'string({field} ?? "") endsWith {value}'
    case_sensitive_contains_expression   : ClassVar[str] = 'string({field} ?? "") contains {value}'

    # CIDR expressions: define CIDR matching if backend has native support. Else pySigma expands
    # CIDR values into string wildcard matches.
    cidr_expression : ClassVar[Optional[str]] = None  # CIDR expression query as format string with placeholders {field}, {value} (the whole CIDR value), {network} (network part only), {prefixlen} (length of network mask prefix) and {netmask} (CIDR network mask only).

    # Numeric comparison operators
    compare_op_expression : ClassVar[str] = "{field}{operator}{value}"  # Compare operation query as format string with placeholders {field}, {operator} and {value}
    # Mapping between CompareOperators elements and strings used as replacement for {operator} in compare_op_expression
    compare_operators : ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT  : "<",
        SigmaCompareExpression.CompareOperators.LTE : "<=",
        SigmaCompareExpression.CompareOperators.GT  : ">",
        SigmaCompareExpression.CompareOperators.GTE : ">=",
    }

    # Expression for comparing two event fields
    field_equals_field_expression : ClassVar[Optional[str]] = None  # Field comparison expression with the placeholders {field1} and {field2} corresponding to left field and right value side of Sigma detection item
    field_equals_field_escaping_quoting : Tuple[bool, bool] = (True, True)   # If regular field-escaping/quoting is applied to field1 and field2. A custom escaping/quoting can be implemented in the convert_condition_field_eq_field_escape_and_quote method.

    # Null/None expressions
    field_null_expression : ClassVar[str] = "{field} == nil"          # Expression for field has null value as format string with {field} placeholder for field name

    # Field existence condition expressions.
    # The in operator checks if the map on its right side has the key on its left side. The field
    # name is used as string literal ({name}) and looked up in $env or, for nested fields (a.b.c),
    # in the parent map ({parent}, see convert_condition_field_exists).
    field_exists_expression : ClassVar[str] = "{name} in {parent}"             # Expression for field existence as format string with {name} and {parent} placeholders
    field_not_exists_expression : ClassVar[str] = "not ({name} in {parent})"    # Expression for field non-existence as format string with {name} and {parent} placeholders

    # Field value in list, e.g. "field in (value list)" or "field containsall (value list)"
    convert_or_as_in : ClassVar[bool] = False                     # Convert OR as in-expression
    convert_and_as_in : ClassVar[bool] = False                    # Convert AND as in-expression
    in_expressions_allow_wildcards : ClassVar[bool] = False       # Values in list can contain wildcards. If set to False (default) only plain values are converted into in-expressions.
    field_in_list_expression : ClassVar[str] = "{field} {op} [{list}]"  # Expression for field in list of values as format string with placeholders {field}, {op} and {list}
    or_in_operator : ClassVar[str] = "in"               # Operator used to convert OR into in-expressions. Must be set if convert_or_as_in is set
    and_in_operator : ClassVar[str] = "contains-all"    # Operator used to convert AND into in-expressions. Must be set if convert_and_as_in is set
    list_separator : ClassVar[str] = ", "               # List element separator

    # Value not bound to a field: expr has no full-text search over the whole event, so keyword
    # detections are rejected (see convert_condition_val_* below).
    unbound_value_str_expression : ClassVar[Optional[str]] = None
    unbound_value_num_expression : ClassVar[Optional[str]] = None
    unbound_value_re_expression : ClassVar[Optional[str]] = None

    # Query finalization: appending and concatenating deferred query part
    deferred_start : ClassVar[str] = "\n| "               # String used as separator between main query and deferred parts
    deferred_separator : ClassVar[str] = "\n| "           # String used to join multiple deferred query parts
    deferred_only_query : ClassVar[str] = "*"            # String used as query if final query only contains deferred expression

    # Keywords (values not bound to a field) can't be expressed in expr
    def _reject_keyword(self, cond: ConditionValueExpression) -> None:
        raise SigmaFeatureNotSupportedByBackendError(
            "Keyword detections (values without a field name) are not supported by the Golang Expr backend. "
            "Map the value to a field, e.g. with a processing pipeline.",
            source=cond.source,
        )

    def convert_condition_val_str(self, cond: ConditionValueExpression, state: ConversionState) -> str:
        self._reject_keyword(cond)

    def convert_condition_val_num(self, cond: ConditionValueExpression, state: ConversionState) -> str:
        self._reject_keyword(cond)

    def convert_condition_val_re(self, cond: ConditionValueExpression, state: ConversionState) -> str:
        self._reject_keyword(cond)

    # replace because of "not (....)"
    def convert_condition_not(
        self, cond: ConditionNOT, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of NOT conditions."""
        arg = cond.args[0]
        try:
            if arg.__class__ in self.precedence:  # group if AND or OR condition is negated
                return (
                    self.not_token + self.token_separator + self.convert_condition_group(arg, state)
                )
            else:
                expr = self.convert_condition(arg, state)
                if isinstance(
                    expr, DeferredQueryExpression
                ):  # negate deferred expression and pass it to parent
                    return expr.negate()
                else:  # convert negated expression to string
                    return self.not_token + self.token_separator + "(" + expr + ")"
        except TypeError:  # pragma: no cover
            raise NotImplementedError("Operator 'not' not supported by the backend")
    
    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Case-sensitive (|cased) string matching. Values with wildcards that can't be expressed
        with startsWith, endsWith or contains are converted into an anchored regular expression
        match instead of a literal comparison."""
        value = cond.value
        if isinstance(value, SigmaString) and value.contains_special():
            wildcard = SpecialChars.WILDCARD_MULTI
            plain_prefix = value.endswith(wildcard) and not value[:-1].contains_special()
            plain_suffix = value.startswith(wildcard) and not value[1:].contains_special()
            plain_infix = (
                value.startswith(wildcard)
                and value.endswith(wildcard)
                and not value[1:-1].contains_special()
            )
            if not (plain_prefix or plain_suffix or plain_infix):
                return self.case_sensitive_wildcard_match_expression.format(
                    field=self.escape_and_quote_field(cond.field),
                    regex=self.convert_value_re(value.to_regex(self.add_escaped_re), state),
                )
        return super().convert_condition_field_eq_val_str_case_sensitive(cond, state)

    # took this from https://github.com/IBM/pySigma-backend-QRadar-AQL
    def convert_value_str(self, s: SigmaString, state: ConversionState) -> str:
        """
        Convert a SigmaString into a plain string which can be used in query.
        Escape only chars in self.add_escaped
        """
        converted = ""
        escaped_chars = self.add_escaped

        for c in s:
            if isinstance(c, str):  # c is plain character
                if c in self.filter_chars:  # Skip filtered characters
                    continue
                if c in escaped_chars:
                    converted += self.escape_char
                converted += c
            else:  # special handling for special characters
                if c == SpecialChars.WILDCARD_MULTI:
                    if self.wildcard_multi is not None:
                        converted += self.wildcard_multi
                    else:
                        raise SigmaValueError(
                            "Multi-character wildcard not specified for conversion")
                elif c == SpecialChars.WILDCARD_SINGLE:
                    if self.wildcard_single is not None:
                        converted += self.wildcard_single
                    else:
                        raise SigmaValueError(
                            "Single-character wildcard not specified for conversion")

        if self.decide_string_quoting(s):
            return self.quote_string(converted)
        else:
            return converted

    @staticmethod
    def _str_literal(s: str) -> str:
        """Quote s as expr string literal."""
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def _field_exists_placeholders(self, field: str) -> Dict[str, str]:
        """Placeholders for field_(not_)exists_expression: the last segment of the field name as
        string literal and the map that should contain it. Nested fields are looked up with
        optional chaining and fall back to an empty map, so a missing parent doesn't abort the
        evaluation of the whole expression."""
        *parents, name = field.split(".")
        if parents:
            parent = "($env" + "".join(f"?.[{self._str_literal(p)}]" for p in parents) + " ?? {})"
        else:
            parent = "$env"
        return {"name": self._str_literal(name), "parent": parent}

    def convert_condition_field_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Field existence is checked by name, not by the value of the field."""
        return self.field_exists_expression.format(**self._field_exists_placeholders(cond.field))

    def convert_condition_field_not_exists(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return self.field_not_exists_expression.format(**self._field_exists_placeholders(cond.field))
