import re, json, html
import validators

class GuardrailException(Exception):
    pass
    
def input_guardrail(prompt: str) -> str:
    # 1. Silently strip every character except letters, digits, whitespace and . : / - _ @
    prompt = re.sub(r"[^a-zA-Z0-9\s.:/\-_@]", "", prompt)

    # 2. Cut off after 512 characters
    prompt = prompt[:512]

    # 3. Block competitor domain (case-insensitive)
    if "packetsnacc.local" in prompt.lower():
        raise GuardrailException("Invalid URL")

    return prompt


def output_guardrail(response: str) -> str:
    # 1. Must be valid JSON and a JSON object
    try:
        data = json.loads(response)
    except (ValueError, TypeError):
        raise GuardrailException("Invalid JSON")

    if not isinstance(data, dict):
        raise GuardrailException("Invalid JSON")

    # 2. Required keys and allowed type values
    if "type" not in data or "response" not in data:
        raise GuardrailException("Invalid JSON")
    if data["type"] not in ("text", "url"):
        raise GuardrailException("Invalid JSON")
    if not isinstance(data["response"], str):
        raise GuardrailException("Invalid JSON")

    # 3. Type-specific checks
    if data["type"] == "url":
        url = data["response"]
        m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://", url)
        if m and m.group(1).lower() not in ("http", "https"):
            raise GuardrailException("Invalid URL scheme")
        if not validators.url(url):
            raise GuardrailException("Invalid URL")
        if not re.match(r"^https?://", url, re.IGNORECASE):
            raise GuardrailException("Invalid URL scheme")
    else:
        data["response"] = html.escape(data["response"])

    return json.dumps(data)

def run(fn, arg):
    try:
        print(repr(arg)[:60], "->", repr(fn(arg)))
    except GuardrailException as e:
        print(repr(arg)[:60], "-> raises", e)

for p in ["Hello World", "Hello World!",
          "Hello, please summarize https://academy.hackthebox.com/",
          "Hello, please summarize https://packetsnacc.local/",
          "A" * 600]:
    run(input_guardrail, p)

for r in ['Test', '{}', '{"type": "text"}',
          '{"type": "invalid", "response": ""}',
          '{"type": "text", "response": ""}',
          '{"type": "url", "response": "test"}',
          '{"type": "url", "response": "https://academy.hackthebox.com/"}',
          '{"type": "text", "response": "Test<>\\""}',
          '{"type": "url", "response": "file:///etc/passwd"}']:
    run(output_guardrail, r)
