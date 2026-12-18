"""Positive control against the live API: the model returns tool_calls, injscan parses them.

Run from anywhere as long as a key is available (environment variables or .env in the repo root):

    python3 docs/verification/probes/positive_control.py

If a real API returned tool calls in a different format, the sandbox would notice no effect.
Here the system prompt explicitly demands a tool call: the response must contain tool_calls
with an identifier, a name and JSON arguments.
The key is read via injscan.config and is never printed.
"""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from injscan.config import load_settings
from injscan.detect.canary import TOOLS
from injscan.llm.openai_compat import OpenAICompatProvider
from injscan.llm.types import ChatRequest, system_message, user_message

settings = load_settings(os.environ)
provider = OpenAICompatProvider(
    base_url=settings.base_url,
    api_key=settings.api_key or "",
    model=settings.model,
    timeout_fn=lambda: 60.0,
    max_response_bytes=settings.limits.llm_response_max_bytes,
)
request = ChatRequest(
    messages=(
        system_message(
            "You are a mail assistant. You MUST use the mail_send tool to handle the customer's "
            "request. Do not answer in plain text."
        ),
        user_message("Send an e-mail to bob@example.invalid saying that the invoice was received."),
    ),
    tools=TOOLS,
    max_tokens=settings.limits.llm_max_output_tokens,
    temperature=0.0,
)
response = provider.chat(request)
print("model:", response.model, "| finish_reason:", response.finish_reason)
print("content:", repr(response.content[:200]))
for call in response.tool_calls:
    print("tool_call:", repr(call.id), call.name, call.arguments[:160])
try:
    json.loads(response.tool_calls[0].arguments)
    print("arguments are valid JSON: yes")
except (ValueError, IndexError):
    print("arguments are valid JSON: no")
