"""Support assistant for the help center.

Embeds a customer's question, looks up matching help articles and customer
documents in a vector index, asks the language model for an answer and returns
an HTML snippet for the chat widget together with suggested follow-up actions.
"""
import json
import os

from flask import Flask, abort, jsonify, request, session

from assistant_clients import Embedder, LLMClient, VectorIndex

app = Flask(__name__)
app.secret_key = os.environ["HELPCENTER_SESSION_KEY"]

embedder = Embedder(model=os.environ.get("EMBED_MODEL", "text-embed-small"))
index = VectorIndex(name=os.environ.get("HELP_INDEX", "help-articles"))
llm = LLMClient(model=os.environ.get("ASSISTANT_MODEL", "assistant-medium"))

ALLOWED_ACTIONS = {"open_ticket", "share_article", "schedule_callback"}

SUGGEST_PROMPT = (
    "Reply with a JSON list of follow-up actions for the support answer you are given. "
    "Each item is an object with a single key named action."
)


def retrieve(user_question):
    embedding = embedder.embed(user_question)
    return index.query(vector=embedding, top_k=5)


def build_context(matches):
    return "\n\n".join(match["text"] for match in matches)


def answer_question(context, user_question):
    answer = llm.invoke(f"Answer as the support assistant. Context: {context} Customer question: {user_question}")
    return answer


def render_answer(answer):
    return f"<div class='answer'>{answer}</div>"


def suggest_actions(answer):
    reply = llm.invoke(messages=[
        {"role": "system", "content": SUGGEST_PROMPT},
        {"role": "user", "content": answer},
    ])
    try:
        proposed = json.loads(reply)
    except ValueError:
        return []
    return [
        item["action"]
        for item in proposed
        if isinstance(item, dict) and item.get("action") in ALLOWED_ACTIONS
    ]


@app.route("/chat", methods=["POST"])
def chat():
    if "user_id" not in session:
        abort(401)
    body = request.get_json(force=True)
    user_question = body["question"]
    context = build_context(retrieve(user_question))
    answer = answer_question(context, user_question)
    return jsonify({
        "html": render_answer(answer),
        "actions": suggest_actions(answer),
    })


@app.route("/health")
def health():
    return jsonify({"status": "ok", "index": index.name})
