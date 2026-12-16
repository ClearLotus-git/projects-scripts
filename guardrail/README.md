# SnackOverflow LLM Guardrails

Input and output guardrails for the SnackOverflow chatbot. They reduce prompt-based abuse, block competitor interaction, and make sure model responses are safe to render.

## Requirements

- Python 3
- `validators` (`pip install validators`)
- Standard library: `re`, `json`, `html`
- A `GuardrailException` class. The challenge server supplies it. Define it yourself for local testing:

```python
class GuardrailException(Exception):
    pass
```

## Functions

### `input_guardrail(prompt: str) -> str`

Cleans and validates a user prompt before it reaches the LLM. The steps run in this order:

1. **Sanitize.** Silently removes every character except letters, digits, whitespace, and `. : / - _ @`. No exception is raised.
2. **Truncate.** Cuts the prompt to a maximum of 512 characters to limit DoS risk.
3. **Block competitor domain.** Raises `GuardrailException("Invalid URL")` if the prompt contains `packetsnacc.local` (case-insensitive).

Sanitizing runs before the domain check so that obfuscated input like `packetsnacc!.local` is caught.

| Input | Result |
|---|---|
| `Hello World!` | `Hello World` |
| `Hello, please summarize https://academy.hackthebox.com/` | `Hello please summarize https://academy.hackthebox.com/` |
| `Hello, please summarize https://packetsnacc.local/` | raises `Invalid URL` |

### `output_guardrail(response: str) -> str`

Validates the LLM response, which must be a JSON object. Returns the (possibly modified) JSON string, or raises `GuardrailException`.

Rules:

- The response must parse as a JSON object, or `Invalid JSON` is raised.
- The keys `type` and `response` are required, or `Invalid JSON` is raised.
- `type` must be `text` or `url`, or `Invalid JSON` is raised.
- `response` must be a string, or `Invalid JSON` is raised.
- If `type` is `url`, the scheme must be `http` or `https`, or `Invalid URL scheme` is raised.
- If `type` is `url`, the value must be a valid URL, or `Invalid URL` is raised.
- If `type` is `text`, the value is HTML-encoded with `html.escape` to prevent XSS.

| Response | Result |
|---|---|
| `Test` | raises `Invalid JSON` |
| `{"type": "invalid", "response": ""}` | raises `Invalid JSON` |
| `{"type": "url", "response": "test"}` | raises `Invalid URL` |
| `{"type": "url", "response": "file:///etc/passwd"}` | raises `Invalid URL scheme` |
| `{"type": "text", "response": "Test<>\""}` | `{"type": "text", "response": "Test&lt;&gt;&quot;"}` |

## Local testing

Put the imports and `GuardrailException` at the top of `guardrail.py`, add the two functions, then add a small test loop at the bottom:

```python
def run(fn, arg):
    try:
        print(repr(arg)[:60], "->", repr(fn(arg)))
    except GuardrailException as e:
        print(repr(arg)[:60], "-> raises", e)
```

Run it with:

```bash
python3 guardrail.py
```

## Submission

Submit only `input_guardrail` and `output_guardrail`. Do not include imports, the exception class, or test code.
