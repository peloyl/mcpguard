import pytest

from mcpguard.yamlmini import YamlError, parse


def test_nested_policy_shape():
    data = parse("name: t\ndefault: deny\nrules:\n  - id: r\n    tool: \"fs.*\"\n"
                 "    constraints:\n      rate_limit:\n        max: 5\n        window_seconds: 60\n"
                 "      deny:\n        - \"**/.env\"\n        - sudo\n")
    assert data["rules"][0]["constraints"]["rate_limit"]["max"] == 5
    assert data["rules"][0]["constraints"]["deny"] == ["**/.env", "sudo"]

def test_scalars_and_comments():
    data = parse("# comment\na: 1 # trailing\nb: true\nc: 1.5\nd: null\ne: [1, two]\n")
    assert data == {"a": 1, "b": True, "c": 1.5, "d": None, "e": [1, "two"]}

def test_tabs_rejected():
    with pytest.raises(YamlError):
        parse("a:\n\tb: 1\n")
