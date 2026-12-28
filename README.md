# TestPilot AI
    pip install -r requirements.txt
    playwright install chromium
    uvicorn app:app
Open http://127.0.0.1:8000. Run locally only: there is no login.

Optional assistant (any OpenAI-compatible API): set LLM_API_KEY, LLM_MODEL and, if needed, LLM_BASE_URL.

Safety: non-GET requests are blocked and risky-looking links and buttons are skipped.
GET links can still change data on badly designed sites, so test a staging copy.

Local and private addresses are blocked. To test your own local app, set ALLOW_PRIVATE=1.
The address check is not a full sandbox (DNS rebinding can bypass it). Do not host this publicly without network isolation.
