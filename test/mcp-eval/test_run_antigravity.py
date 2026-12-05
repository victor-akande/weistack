"""Tests run-antigravity.py's reading of an `agy -p --output-format
stream-json` stream, in the shapes agy writes them. No model runs:

    python3 -m unittest discover -s test/mcp-eval -p 'test_*.py'
"""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("run_antigravity", os.path.join(HERE, "run-antigravity.py"))
run_antigravity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_antigravity)

SERVER = "weistack-eval-1"
TOOLS = "/home/u/.gemini/antigravity-cli/mcp/" + SERVER


def stream(*events):
    return "\n".join(json.dumps(e) for e in events) + "\n"


def tool(name, state="DONE", **params):
    return {"event": "step_update", "step_update": {"step_index": 1, "state": state, "step_type": "tool",
                                                    "tool_name": name, "tool_info": {"name": name, "parameters": params}}}


def mcp(tool_name, server=SERVER, state="DONE"):
    return tool("call_mcp_tool", state, Arguments={}, ServerName=server, ToolName=tool_name)


def result(response, status="SUCCESS"):
    return {"event": "result", "result": {"status": status, "response": response}}


ANSWER = "<summary>listed</summary>\n<feedback>clear names</feedback>\n<response>3</response>"


class ParseTest(unittest.TestCase):
    def parse(self, *events):
        return run_antigravity.parse(stream(*events), SERVER, TOOLS)

    def test_answer_and_weistack_calls(self):
        s = self.parse(
            {"event": "init", "init": {"tools": ["call_mcp_tool"]}},
            {"event": "step_update", "step_update": {"state": "ACTIVE", "step_type": "tool", "tool_name": "call_mcp_tool"}},
            mcp("weistack_search_operations"),
            mcp("weistack_call_operation", state="ERROR"),
            {"event": "step_update", "step_update": {"state": "ACTIVE", "step_type": "agent_response", "text_delta": "<resp"}},
            result(ANSWER))
        self.assertEqual(s["calls"], ["weistack_search_operations", "weistack_call_operation"])
        self.assertEqual((s["other_tools"], s["errors"]), ([], []))
        self.assertEqual(run_antigravity.tag(s["text"], "response"), "3")

    def test_reading_the_tool_descriptions_is_not_another_tool(self):
        s = self.parse(tool("read_file", Path=TOOLS + "/instructions.md"),
                       tool("read_file", Path=TOOLS + "/weistack_whoami.json"), result(ANSWER))
        self.assertEqual(s["other_tools"], [])

    def test_reading_a_saved_tool_result_is_not_another_tool(self):
        steps = "/home/u/.gemini/antigravity-cli/brain/c1/.system_generated/steps/"
        s = self.parse({"event": "init", "conversation_id": "c1", "init": {}},
                       mcp("weistack_call_operation"),
                       tool("read_file", Path=steps + "10/output.txt", StartLine=1, EndLine=100),
                       tool("read_file", Path=steps.replace("/c1/", "/c2/") + "3/output.txt"),
                       tool("read_file", Path=steps + "10/../../../../c2/notes.md"),
                       result(ANSWER))
        self.assertEqual(s["other_tools"], ["read_file", "read_file"])

    def test_other_tools_are_counted(self):
        s = self.parse(
            tool("read_file", Path="/home/u/.config/weistack/data.db"),
            tool("read_file", Path=TOOLS + "/../other/x.json"),
            tool("view_file", AbsolutePath="/etc/hosts"),
            tool("run_command", state="ERROR", CommandLine="curl 127.0.0.1"),
            tool("search_web", Query="weistack"),
            mcp("list_issues", server="github"),
            tool("finish"),
            result(ANSWER))
        self.assertEqual(s["other_tools"], ["read_file", "read_file", "view_file", "run_command", "search_web", "call_mcp_tool"])
        self.assertEqual(s["calls"], [])

    def test_a_failed_session_is_an_error(self):
        s = self.parse(result("", status="ERROR"))
        self.assertEqual(len(s["errors"]), 1)
        self.assertEqual(run_antigravity.tag(s["text"], "response"), "")


if __name__ == "__main__":
    unittest.main()
