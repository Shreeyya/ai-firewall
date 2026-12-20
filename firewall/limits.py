"""LLM10: Unbounded Consumption. Cap request size, output size and a daily
token budget per client. Token counts are estimates (about 4 characters each).
In-memory: counters reset when the server restarts."""
import datetime
from collections import defaultdict


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


class Budget:
    def __init__(self, daily_tokens: int):
        self.limit = daily_tokens
        self.day = datetime.date.today()
        self.used: dict[str, int] = defaultdict(int)

    def _roll(self):
        today = datetime.date.today()
        if today != self.day:
            self.day, self.used = today, defaultdict(int)

    def would_exceed(self, client: str, tokens: int) -> bool:
        self._roll()
        return bool(self.limit) and self.used[client] + tokens > self.limit

    def charge(self, client: str, tokens: int) -> None:
        self._roll()
        self.used[client] += tokens
