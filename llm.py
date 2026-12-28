import os
import httpx

def llm(prompt):
    key = os.getenv("LLM_API_KEY")
    if not key:
        return ""
    try:
        r = httpx.post(os.getenv("LLM_BASE_URL", "https://api.openai.com/v1") + "/chat/completions",
            headers={"Authorization": f"Bearer {key}"}, timeout=60,
            json={"model": os.environ["LLM_MODEL"], "messages": [{"role": "user", "content": prompt}]})
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
    except httpx.TimeoutException:
        return "AI service timed out. Try again."
    except httpx.HTTPStatusError as e:
        hint = {401: "check LLM_API_KEY", 404: "check LLM_MODEL and LLM_BASE_URL", 429: "rate limit reached"}
        return f"AI request failed ({e.response.status_code}: {hint.get(e.response.status_code, 'provider error')})."
    except Exception:
        return "AI service is unavailable or returned an unexpected response."

