"""Runtime tracer: observed-executed is ground truth, dead code stays out."""
from sentinel_reach import trace


def test_records_executed_python_and_c_calls_but_not_dead_code():
    def helper():
        return sum([1, 2, 3])  # sum is a C builtin -> c_call event

    def unused():
        return 0

    def entry():
        return helper()

    executed = trace.run_callable(entry)

    assert any(n.endswith("helper") for n in executed)
    assert any(n == "builtins.sum" for n in executed)  # C-level call captured
    assert not any("unused" in n for n in executed)  # never called -> not observed


def test_reconstructs_call_stack_to_a_function():
    def helper():
        return 1

    def entry():
        return helper()

    executed, stacks = trace.run_with_stacks(entry)
    assert any(n.endswith("helper") for n in executed)
    # the stack recorded when helper ran should include its caller, entry.
    helper_key = next(n for n in stacks if n.endswith("helper"))
    assert any("entry" in frame for frame in stacks[helper_key])


def test_profiler_is_restored_afterwards():
    import sys

    assert sys.getprofile() is None
    trace.run_callable(lambda: None)
    assert sys.getprofile() is None
