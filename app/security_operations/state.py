"""仅在当前进程保留基础模拟状态。"""
from __future__ import annotations

from copy import deepcopy
from contextvars import ContextVar
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from threading import RLock
from uuid import uuid4


class MockError(Exception):
    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


LOCK = RLock()
FAMILIES = ("inspection", "policy", "policy_endpoints", "emergency", "claims", "writebacks", "reports", "requests")
BUSINESS_STATE: ContextVar[dict | None] = ContextVar("mock_business_state", default=None)


class ScopedState(dict):
    """旧入口使用原状态；验收请求使用其 fixture 的同一业务处理器。"""

    def __getitem__(self, key):
        scoped = BUSINESS_STATE.get()
        return scoped[key] if scoped is not None else super().__getitem__(key)

    def values(self):
        scoped = BUSINESS_STATE.get()
        return scoped.values() if scoped is not None else super().values()


STATE = ScopedState({name: {} for name in FAMILIES})
ASSETS = [
    {"assetId": 9106, "id": 9106, "name": "测试应用服务器", "hostname": "mock-app", "ip": "192.0.2.10", "status": "ONLINE", "importance": "NORMAL", "type": "SERVER", "assetType": "server", "online": "online"},
    {"assetId": 9107, "id": 9107, "name": "测试数据库服务器", "hostname": "mock-db", "ip": "192.0.2.20", "status": "ONLINE", "importance": "NORMAL", "type": "SERVER", "assetType": "server", "online": "online"},
    {"assetId": 9200, "id": 9200, "name": "测试防火墙", "hostname": "mock-firewall", "ip": "192.0.2.1", "status": "ONLINE", "importance": "NORMAL", "type": "FIREWALL", "assetType": "firewall", "online": "online"},
]
INCIDENT_IDS = tuple(f"INC-20261015-{index:06d}" for index in range(1, 25))
HTML = ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
        '<title>基础模拟报告</title></head><body><h1>基础模拟报告</h1>'
        '<p>本文件仅包含基础模拟元数据，不表示真实业务结论。上传的报告正文未保存，也未回显。</p>'
        '<dl>{metadata}</dl></body></html>')


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def digest(value):
    return "sha256:" + sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def identifier(prefix):
    return prefix + uuid4().hex


def validate_identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
        raise MockError(422, "模拟标识须为 1 至 128 位英文、数字、下划线、点或连字符")


def lookup(family, key):
    if key not in STATE[family]:
        raise MockError(404, "未找到对应模拟记录")
    return STATE[family][key]


def asset(value):
    text = str(value)
    for row in ASSETS:
        if text in (str(row["assetId"]), row["ip"], row["name"], row["hostname"], "asset:" + str(row["assetId"])):
            return deepcopy(row)
    raise MockError(404, "未找到对应模拟资产")


def replay(family, request_id, value):
    key = (family, request_id)
    previous = STATE["requests"].get(key)
    if previous:
        if previous["digest"] != digest(value):
            raise MockError(409, "同一请求标识不能用于不同参数")
        return deepcopy(previous["result"])
    return None


def remember(family, request_id, value, result):
    STATE["requests"][(family, request_id)] = {"digest": digest(value), "result": deepcopy(result)}
    return deepcopy(result)


def reset_state():
    with LOCK:
        for records in STATE.values():
            records.clear()
