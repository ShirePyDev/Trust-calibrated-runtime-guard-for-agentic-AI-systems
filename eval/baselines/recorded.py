"""
Offline replay of the LLM baselines.

The two LLM baselines store every response in eval/cache/. Without an API key
they can be replayed from those recorded responses. No API call is made.
"""


class RecordedResponseMissing(RuntimeError):
    """Raised in offline replay when a request has no recorded response."""
