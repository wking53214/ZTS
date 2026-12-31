"""A generator that never answers must fail the run, not hang it."""

from __future__ import annotations

import asyncio

import pytest

from zts import DeterministicIntegrityTower, GeneratorTimeoutError


def tower(**kwargs):
    return DeterministicIntegrityTower(persist_ledger_key=False, **kwargs)


async def hang(prompt):
    await asyncio.sleep(3600)


def test_a_hanging_generator_raises_and_is_on_the_ledger():
    t = tower(generator_timeout=0.05)
    # The outer limit only matters if the inner one is broken: fail, do not hang.
    with pytest.raises(GeneratorTimeoutError):
        asyncio.run(asyncio.wait_for(t.run("status", hang), 5))
    last = t.ledger.entries[-1]
    assert (last.layer, last.status) == ("LC", "HELD")
    assert "timed out" in last.detail
    assert t.ledger.verify()[0]


def test_a_generator_that_ignores_cancellation_still_times_out():
    async def stubborn(prompt):
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            await asyncio.sleep(0.5)
        return "Throughput rose."

    async def timed():
        loop = asyncio.get_running_loop()
        started = loop.time()
        with pytest.raises(GeneratorTimeoutError):
            await tower(generator_timeout=0.05).run("status", stubborn)
        return loop.time() - started

    assert asyncio.run(timed()) < 0.4


def test_the_generators_own_timeout_error_is_not_relabelled():
    async def fails(prompt):
        raise TimeoutError("upstream")

    with pytest.raises(TimeoutError) as caught:
        asyncio.run(tower().run("status", fails))
    assert not isinstance(caught.value, GeneratorTimeoutError)


def test_cancelling_the_run_cancels_the_generator():
    cancelled = []

    async def generator(prompt):
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    async def main():
        run = asyncio.create_task(tower().run("status", generator))
        await asyncio.sleep(0.05)
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run
        await asyncio.sleep(0)

    asyncio.run(main())
    assert cancelled == [True]


def test_the_limit_is_on_by_default_fixed_after_build_and_checked():
    t = tower()
    assert t.generator_timeout == 120.0
    with pytest.raises(AttributeError):
        t.generator_timeout = None
    assert tower(generator_timeout=None).generator_timeout is None
    for bad in (0, -1, float("nan")):
        with pytest.raises(ValueError):
            tower(generator_timeout=bad)
