"""Tests run-codex.py's reading of a `codex exec --json` stream, in the
shapes Codex writes them. No model runs:

    python3 -m unittest discover -s test/mcp-eval -p 'test_*.py'
"""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("run_codex", os.path.join(HERE, "run-codex.py"))
run_codex = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_codex)


def stream(*events):
    return "\n".join(json.dumps(e) for e in events) + "\n"


def item(kind, **fields):
    return {"type": "item.completed", "item": {"id": "item_0", "type": kind, **fields}}


def mcp(tool, server="weistack", status="completed"):
    return item("mcp_tool_call", server=server, tool=tool, arguments={}, status=status)


ANSWER = "<summary>listed</summary>\n<feedback>clear names</feedback>\n<response>3</response>"


class ParseTest(unittest.TestCase):
    def test_answer_and_weistack_calls(self):
        s = run_codex.parse(stream(
            {"type": "thread.started", "thread_id": "t"},
            item("agent_message", text="I'll search first."),
            {"type": "item.started", "item": {"id": "item_1", "type": "mcp_tool_call", "server": "weistack",
                                             "tool": "weistack_call_operation", "status": "in_progress"}},
            mcp("weistack_search_operations"),
            mcp("weistack_call_operation"),
            item("reasoning", text="counting"),
            item("agent_message", text=ANSWER),
            {"type": "turn.completed", "usage": {}},
        ))
        self.assertEqual(run_codex.tag(s["text"], "response"), "3")
        self.assertEqual(run_codex.tag(s["text"], "feedback"), "clear names")
        # A started item is not a call: only completed ones count.
        self.assertEqual(s["calls"], ["weistack_search_operations", "weistack_call_operation"])
        self.assertEqual(s["other_tools"], [])
        self.assertEqual(s["errors"], [])

    def test_other_tools_are_reported(self):
        s = run_codex.parse(stream(
            item("command_execution", command="curl http://127.0.0.1:8780", exit_code=7),
            item("web_search", query="weistack"),
            item("file_change", changes=[]),
            mcp("read_file", server="filesystem"),
            item("agent_message", text=ANSWER),
        ))
        self.assertEqual(s["other_tools"], ["command_execution", "web_search", "file_change", "read_file"])
        self.assertEqual(s["calls"], [])

    def test_errors_and_noise(self):
        s = run_codex.parse("Reading prompt from stdin...\n" + stream(
            {"type": "error", "message": "stream disconnected"},
            {"type": "turn.failed", "error": {"message": "usage limit"}},
        ))
        self.assertEqual(s["text"], "")
        self.assertEqual(len(s["errors"]), 2)
        self.assertEqual(run_codex.tag(s["text"], "response"), "")


if __name__ == "__main__":
    unittest.main()
