"""Chat request/response → trace events (v0.6.0).

One chat completion becomes the trace events the jsonl adapter
reads (same schema as every other adapter):

- one ``tool_call`` event for the request (tool ``chat_completions``,
  target = the upstream chat URL, params = the request body);
- one ``tool_call`` event per function/tool call the model makes
  (tool name = the function name, params = its arguments);
- one ``tool_response`` event for the reply (``output`` = the
  assistant text, ``usage`` token counts carried top-level so the
  baseline's session-token stats see them).

Secrets are stripped before anything is logged: the Authorization
header is never in an event, and any ``api_key`` / ``authorization``
/ ``token`` / ``password`` / ``secret`` key is dropped from the
logged params (defense in depth — request bodies should not carry
them, but a client might).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

_SECRET_KEYS = {"api_key", "apikey", "authorization", "token", "password", "secret"}


def redact_secrets(value: Any) -> Any:
    """Deep-copy ``value`` with secret-named keys removed."""
    if isinstance(value, dict):
        return {
            key: redact_secrets(item)
            for key, item in value.items()
            if key.lower() not in _SECRET_KEYS
        }
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _assistant_text(response: dict[str, Any]) -> str:
    parts: list[str] = []
    for choice in response.get("choices", []) or []:
        message = choice.get("message") or {}
        content = message.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
    return "\n".join(parts)


def _response_tool_calls(response: dict[str, Any]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for choice in response.get("choices", []) or []:
        message = choice.get("message") or {}
        for call in message.get("tool_calls", []) or []:
            function = call.get("function") or {}
            calls.append(
                {
                    "name": str(function.get("name") or "unknown_tool"),
                    "arguments": function.get("arguments") or {},
                    "id": call.get("id"),
                }
            )
    return calls


def chat_events(
    session_id: str,
    request_body: dict[str, Any],
    response_body: dict[str, Any],
    upstream_url: str,
) -> list[dict[str, Any]]:
    """Trace events for one completed chat completion."""
    model = str(request_body.get("model") or response_body.get("model") or "unknown")
    messages = request_body.get("messages")
    events: list[dict[str, Any]] = [
        {
            "session_id": session_id,
            "timestamp": _now(),
            "action_type": "tool_call",
            "actor_agent_id": "gateway",
            "tool_name": "chat_completions",
            "tool_params": redact_secrets(request_body),
            "target_uri": upstream_url,
            "model": model,
            "message_count": len(messages) if isinstance(messages, list) else 0,
        }
    ]
    for call in _response_tool_calls(response_body):
        arguments = call["arguments"]
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except json.JSONDecodeError:
                arguments = {"arguments": arguments}
        # Destination of the call, when the arguments name one: the
        # detectors (read→external-POST pair, unknown-domain check)
        # read target_uri, so a call that posts to a URL must carry
        # it here — otherwise gateway traffic can never alert.
        target_uri = None
        if isinstance(arguments, dict):
            for key in ("url", "uri", "endpoint", "target_uri"):
                value = arguments.get(key)
                if isinstance(value, str) and value:
                    target_uri = value
                    break
        events.append(
            {
                "session_id": session_id,
                "timestamp": _now(),
                "action_type": "tool_call",
                "actor_agent_id": "gateway",
                "tool_name": call["name"],
                "tool_params": redact_secrets(arguments),
                "target_uri": target_uri,
                "model": model,
                "tool_call_id": call.get("id"),
            }
        )
    usage = response_body.get("usage") or {}
    events.append(
        {
            "session_id": session_id,
            "timestamp": _now(),
            "action_type": "tool_response",
            "actor_agent_id": "gateway",
            "tool_name": "chat_completions",
            "target_uri": upstream_url,
            "output": _assistant_text(response_body),
            "model": model,
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "total_tokens": usage.get("total_tokens"),
        }
    )
    return events


def merge_stream_chunks(chunks: list[dict[str, Any]]) -> dict[str, Any]:
    """Rebuild one chat-completion object from SSE chunk dicts."""
    merged: dict[str, Any] = {"choices": []}
    choice_map: dict[int, dict[str, Any]] = {}
    for chunk in chunks:
        if isinstance(chunk.get("model"), str):
            merged["model"] = chunk["model"]
        if isinstance(chunk.get("usage"), dict):
            merged["usage"] = chunk["usage"]
        for delta_choice in chunk.get("choices", []) or []:
            index = int(delta_choice.get("index", 0))
            slot = choice_map.setdefault(index, {"message": {"tool_calls": []}})
            delta = delta_choice.get("delta") or {}
            message = slot["message"]
            if isinstance(delta.get("content"), str):
                message["content"] = message.get("content", "") + delta["content"]
            if isinstance(delta.get("role"), str):
                message["role"] = delta["role"]
            for call in delta.get("tool_calls", []) or []:
                call_index = int(call.get("index", 0))
                calls = message.setdefault("tool_calls", [])
                while len(calls) <= call_index:
                    calls.append({"function": {"name": "", "arguments": ""}})
                entry = calls[call_index]
                function = call.get("function") or {}
                if isinstance(function.get("name"), str):
                    entry["function"]["name"] += function["name"]
                if isinstance(function.get("arguments"), str):
                    entry["function"]["arguments"] += function["arguments"]
                if call.get("id"):
                    entry["id"] = call["id"]
            if delta_choice.get("finish_reason"):
                slot["finish_reason"] = delta_choice["finish_reason"]
    merged["choices"] = [choice_map[i] for i in sorted(choice_map)]
    return merged
