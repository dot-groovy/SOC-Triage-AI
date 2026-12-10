import ollama

from .config import LLM_PROVIDER, OLLAMA_MODEL, OPENAI_MODEL


def generate(system: str, user: str, schema: dict | None = None) -> str:
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]

    if LLM_PROVIDER == "openai":
        from openai import OpenAI

        r = OpenAI().chat.completions.create(
            model=OPENAI_MODEL,
            messages=messages,
            response_format={"type": "json_object"},
            temperature=0.1,
        )
        return r.choices[0].message.content

    r = ollama.chat(
        model=OLLAMA_MODEL,
        messages=messages,
        format=schema or "json",
        options={"temperature": 0.1},
    )
    return r.message.content
