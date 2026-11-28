import asyncio

from keyproviders.sse import follow_sse


class Streams:
    def __init__(self, scripted):
        self.scripted = list(scripted)

    async def stream_sse(self, path):
        if not self.scripted:
            await asyncio.sleep(3600)
        for item in self.scripted.pop(0):
            if isinstance(item, Exception):
                raise item
            yield "key", item


def test_follow_sse_reconnects_and_parses():
    seen, events = [], []

    async def handle(event, data):
        seen.append((event, data))

    async def go():
        task = asyncio.ensure_future(follow_sse(
            Streams([['{"a": 1}', ConnectionError("drop")], ['{"a": 2}']]), "/s", handle,
            lambda e, **f: events.append(e)))
        for _ in range(100):
            if len(seen) == 2:
                break
            await asyncio.sleep(0.02)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(go())
    assert seen == [("key", {"a": 1}), ("key", {"a": 2})]
    assert "stream_reconnect" in events and "stream_error" in events
