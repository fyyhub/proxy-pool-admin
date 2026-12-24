import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import admin, collector, db, gateway, stats, validator

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("pool")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    try:
        collector.reload_sources()
    except collector.ConfigError as exc:
        log.error("sources.yaml 没有加载：%s", exc)

    tasks = [asyncio.create_task(stats.loop())]
    if os.environ.get("POOL_COLLECT", "1") != "0":
        tasks.append(asyncio.create_task(collector.loop()))
    if os.environ.get("POOL_VALIDATE", "1") != "0":
        try:
            validator.configured()
        except ValueError as exc:
            log.error("验证流程未启用：%s", exc)
        else:
            tasks.append(asyncio.create_task(validator.loop()))
    if os.environ.get("POOL_GATEWAY", "1") != "0":
        tasks.append(asyncio.create_task(gateway.loop()))
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(title="proxy-pool", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
admin.install(app)
