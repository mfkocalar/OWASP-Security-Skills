"""Operations assistant runner.

Reads a support ticket, asks the language model for a plan, and runs the tool
the plan selects: a shell command, a short Python helper or a pod listing.
The loop keeps going until the model reports that the ticket is resolved.
"""
import json
import re
import subprocess

from ops_llm import client

NAMESPACE_RE = re.compile(r"^[a-z0-9-]{1,40}$")
FOLLOWUP_HEADER = "Previous tool results follow. Choose the next tool or answer done."


def open_plan(user_name, user_ticket):
    plan = client.generate(f"You are the operations assistant. Follow company policy. Ticket from {user_name}: {user_ticket}")
    return plan


def parse_action(reply_text):
    action = json.loads(reply_text)
    return {"tool": action.get("tool", "done"), "argument": action.get("argument", "")}


def run_shell(command):
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return result.stdout[-4000:]


def run_python(response):
    exec(response.text, {})
    return "helper finished"


def list_pods(namespace):
    if not NAMESPACE_RE.fullmatch(namespace):
        return "namespace rejected"
    result = subprocess.run(["kubectl", "get", "pods", "-n", namespace], capture_output=True, text=True, check=False)
    return result.stdout[-4000:]


def dispatch(action, response):
    tool = action["tool"]
    if tool == "shell":
        return run_shell(action["argument"])
    if tool == "python":
        return run_python(response)
    if tool == "pods":
        return list_pods(action["argument"])
    return "unknown tool"


def build_followup(transcript):
    lines = [FOLLOWUP_HEADER]
    for step in transcript:
        lines.append("%s -> %s" % (step["tool"], step["output"]))
    return "\n".join(lines)


def run_agent(user_name, user_ticket):
    transcript = []
    reply = open_plan(user_name, user_ticket)
    while True:
        action = parse_action(reply.text)
        if action["tool"] == "done":
            return transcript
        output = dispatch(action, reply)
        transcript.append({"tool": action["tool"], "output": output})
        reply = client.generate(build_followup(transcript))
