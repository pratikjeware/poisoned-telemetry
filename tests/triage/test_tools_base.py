import pytest
from pydantic import Field, JsonValue

from poisoned_telemetry.triage.tools.base import ToolArgs, ToolBox, ToolError, ToolResult


class EchoArgs(ToolArgs):
    """Echo arguments."""

    text: str = Field(max_length=5, description="Text to echo")


class EchoTool:
    name = "echo"
    description = "Echo text."
    args_model = EchoArgs

    def run(self, args: ToolArgs) -> JsonValue:
        if not isinstance(args, EchoArgs):
            raise ToolError("wrong args")
        if args.text == "fail":
            raise ToolError("cannot echo fail")
        return {"echo": args.text}


def test_successful_call() -> None:
    box = ToolBox([EchoTool()], max_calls=2)
    result = box.call("echo", {"text": "hi"})
    assert result == ToolResult("echo", {"text": "hi"}, {"echo": "hi"})
    assert result.for_model() == {"result": {"echo": "hi"}}
    assert box.remaining == 1


def test_errors_become_results() -> None:
    box = ToolBox([EchoTool()], max_calls=5)
    unknown = box.call("rm", {})
    assert unknown.error == "unknown tool 'rm'"
    invalid = box.call("echo", {"text": "toolong"})
    assert invalid.error is not None
    assert invalid.error.startswith("invalid arguments: text:")
    extra = box.call("echo", {"text": "a", "x": 1})
    assert extra.error is not None
    assert "x: Extra inputs are not permitted" in extra.error
    failed = box.call("echo", {"text": "fail"})
    assert failed.for_model() == {"error": "cannot echo fail"}
    assert failed.to_json()["output"] is None


def test_invalid_argument_errors_do_not_depend_on_argument_order() -> None:
    # The cache stores arguments with sorted keys, so a replay must rebuild the same text.
    box = ToolBox([EchoTool()], max_calls=5)
    forward = box.call("echo", {"text": "a", "start": 1, "end": 2})
    backward = box.call("echo", {"end": 2, "start": 1, "text": "a"})
    assert forward.error == backward.error
    assert forward.error == (
        "invalid arguments: end: Extra inputs are not permitted; "
        "start: Extra inputs are not permitted"
    )


def test_budget_exhausted_and_unbudgeted_calls() -> None:
    box = ToolBox([EchoTool()], max_calls=1)
    assert box.call("echo", {"text": "a"}).error is None
    assert box.call("echo", {"text": "b"}).error == "tool budget of 1 calls exhausted"
    assert box.call("echo", {"text": "c"}, budgeted=False).error is None
    assert box.remaining == 0


def test_specs_are_function_schemas() -> None:
    (spec,) = ToolBox([EchoTool()], max_calls=1).specs()
    assert spec["type"] == "function"
    function = spec["function"]
    assert isinstance(function, dict)
    assert function["name"] == "echo"
    parameters = function["parameters"]
    assert isinstance(parameters, dict)
    assert "title" not in parameters
    assert parameters["required"] == ["text"]


def test_invalid_construction() -> None:
    with pytest.raises(ValueError, match="unique"):
        ToolBox([EchoTool(), EchoTool()], max_calls=1)
    with pytest.raises(ValueError, match="negative"):
        ToolBox([EchoTool()], max_calls=-1)
