import asyncio


async def collect_results(items, probe, on_progress, matched=bool, label=None):
    if on_progress is None:
        return await asyncio.gather(*(probe(item) for item in items))

    async def indexed(index, item):
        return index, await probe(item)

    results = [None] * len(items)
    hits = 0
    tasks = [asyncio.create_task(indexed(i, item)) for i, item in enumerate(items)]
    try:
        for done, future in enumerate(asyncio.as_completed(tasks), 1):
            index, result = await future
            results[index] = result
            hits += bool(matched(result))
            on_progress(done, len(items), hits, label(items[index]) if label else items[index])
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return results
