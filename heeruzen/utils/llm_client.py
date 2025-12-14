# heeruzen/utils/llm_client.py
"""
Lightweight OpenAI client helper.
Uses environment variables:
 - OPENAI_API_KEY (required for LLM use)
 - OPENAI_MODEL (optional, defaults to gpt-4o)
"""

import os

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None


def _client():
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key or not OpenAI:
        return None
    return OpenAI(api_key=api_key)


def chat(messages, model=None, **kwargs):
    """
    messages: list of {"role": "user"/"assistant"/"system", "content": str}
    returns raw text content or None on failure.
    """
    client = _client()
    if not client:
        return None

    model = model or os.getenv("OPENAI_MODEL", "gpt-4o")
    try:
        resp = client.responses.create(
            model=model,
            input=[
                {"role": m["role"], "content": [{"type": "text", "text": m["content"]}]}
                for m in messages
            ],
            **kwargs,
        )
        return resp.output_text
    except Exception:
        return None
