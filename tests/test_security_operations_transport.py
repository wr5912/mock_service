import base64
import json
import logging
import socket
import threading
import time
from urllib.parse import urlsplit

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from app.security_operations.catalog import NATIVE_SOC_TOOLS, SOC_TOOLS
from app.security_operations.router import create_router
from app.security_operations.state import INCIDENT_IDS, reset_state
from app.security_operations.transport import lifespan, mount_mcp


@pytest.fixture(scope="module")
def client():
    app = FastAPI(lifespan=lifespan)
    app.include_router(create_router())
    mount_mcp(app)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert server.started, "隔离测试服务未能启动。"
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=10) as local:
            yield local
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()
        assert not thread.is_alive(), "隔离测试服务未能停止。"


@pytest.fixture(autouse=True)
def clean_state():
    reset_state()


def rpc(client, group, method, params=None):
    response = client.post(
        f"/mcp/{group}/",
        headers={
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize(
    ("group", "count"),
    [("sec-ops", 15), ("inspection", 3), ("policy-configuration", 7), ("emergency-action", 6), ("report", 1)],
)
def test_each_mcp_group_initializes_and_discovers(client, group, count):
    response = rpc(
        client,
        group,
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "mock-service-test", "version": "1.0"},
        },
    )
    assert response["result"]["protocolVersion"] == "2025-11-25"
    initialized = client.post(
        f"/mcp/{group}/",
        headers={"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"},
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert initialized.status_code == 202
    tools = rpc(client, group, "tools/list")["result"]["tools"]
    assert len(tools) == count
    assert len({tool["name"] for tool in tools}) == count
    assert all(tool["inputSchema"]["type"] == "object" for tool in tools)
    assert rpc(client, group, "resources/list")["result"]["resources"] == []
    assert rpc(client, group, "resources/templates/list")["result"]["resourceTemplates"] == []


def test_mcp_text_and_structured_results_match(client):
    result = rpc(client, "sec-ops", "tools/call", {"name": "list_soc_asset", "arguments": {}})["result"]
    assert not result["isError"]
    payload = json.loads(result["content"][0]["text"])
    assert payload == result["structuredContent"]
    assert payload["code"] == 200
    assert payload["data"]


def test_policy_endpoint_tools_execute_over_real_mcp_transport(client):
    body = {"contract_version": "workbench-policy-endpoint-resolution/v1", "request_id": "mcp-basic-endpoints",
            "operation": "ADD", "action": "ALLOW", "source_query": "服务器", "destination_query": "mock-db",
            "protocol": "TCP", "destination_port": 443, "device_query": "测试防火墙"}

    def call(name, body):
        result = rpc(client, "policy-configuration", "tools/call", {"name": name, "arguments": {"body": body}})["result"]
        assert result["isError"] is False
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
        assert result["structuredContent"]["code"] == "200"
        return result["structuredContent"]["data"]

    resolution = call("resolve_policy_endpoints", body)
    assert resolution["resolution_status"] == "SELECTION_REQUIRED"
    selected = call("choose_ambiguous_policy_endpoints", {**body,
        "candidate_set_digest": resolution["candidate_set_digest"],
        "selected_source_candidate_id": resolution["source"]["candidates"][0]["candidate_id"],
        "selected_destination_candidate_id": resolution["destination"]["selected_candidate_id"]})
    operation = call("prepare_policy_configuration", selected["prepare_body"])
    assert operation["task_status"] == "DRAFT"
    assert operation["version"] == 1
    assert operation["confirmation_expires_at"]


def test_unknown_mcp_tool_does_not_echo_input(client, caplog):
    caplog.set_level(logging.DEBUG)
    result = rpc(
        client,
        "inspection",
        "tools/call",
        {"name": "unknown-basic-input-marker", "arguments": {"value": "unreturned-basic-marker"}},
    )["result"]
    assert result["isError"] is True
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    assert "unknown-basic-input-marker" not in json.dumps(result)
    assert "unreturned-basic-marker" not in json.dumps(result)
    assert "unknown-basic-input-marker" not in caplog.text
    assert "unreturned-basic-marker" not in caplog.text


@pytest.mark.parametrize(
    "payload",
    [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_soc_asset", "arguments": "neutral-validation-marker"}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["neutral-validation-marker"]}},
        {"jsonrpc": "2.0", "id": 1, "method": ["neutral-validation-marker"]},
        {"jsonrpc": "2.0", "id": 1, "method": "neutral-validation-marker"},
    ],
)
def test_sdk_protocol_errors_do_not_echo_input(client, payload, caplog):
    caplog.set_level(logging.DEBUG)
    response = client.post(
        "/mcp/sec-ops/",
        headers={"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"},
        json=payload,
    )
    assert response.status_code in (200, 400)
    assert response.json()["error"]["code"] < 0
    assert "neutral-validation-marker" not in response.text
    assert "neutral-validation-marker" not in caplog.text


def test_soc_openapi_describes_real_fixed_gateway_routes(client):
    response = client.get("/api/v1/security-operations/openapi.json")
    assert response.status_code == 200
    spec = response.json()
    assert spec["servers"] == [{"url": "/"}]
    assert len(spec["paths"]) == 19
    assert {item["post"]["operationId"] for item in spec["paths"].values()} == set(SOC_TOOLS)
    name = "ai_soc_master__get_soc_asset_by_asset_id"
    path = f"/api/v1/mcp-resources/{SOC_TOOLS[name]['resource_id']}/tools/{name}/invoke"
    operation = spec["paths"][path]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert "arguments" in schema["properties"]
    result = client.post(path, json={"arguments": {"assetId": 9106}})
    assert result.status_code == 200
    payload = result.json()
    assert payload["status"] == "success"
    assert payload["status_code"] == payload["result"]["code"] == 200
    assert payload["result"]["data"]["assetId"] == 9106


def test_native_soc_catalog_and_pending_query(client):
    operations = {}
    for group in ("correlate", "detect", "event", "graph", "ingest", "master"):
        response = client.get(f"/api/v1/security-operations/native/{group}/openapi.json")
        assert response.status_code == 200
        spec = response.json()
        assert spec["servers"] == [{"url": "/"}]
        for path, methods in spec["paths"].items():
            for method, operation in methods.items():
                operations[f"ai_soc_{group}__{operation['operationId']}"] = method, path, operation
    assert operations.keys() == NATIVE_SOC_TOOLS.keys()
    method, path, pending = operations["ai_soc_correlate__get_correlate_incident_judge_pending"]
    assert (method, path) == ("get", "/correlate/incident/judge/pending")
    assert {p["name"]: p["schema"]["type"] for p in pending["parameters"]} == {
        "pageNum": "integer", "pageSize": "integer", "previewPriority": "boolean",
    }
    response = client.get(path, params={"pageNum": 1, "pageSize": 1, "previewPriority": "false"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["code"] == 200
    data = payload["data"]
    assert (data["pageNum"], data["pageSize"], data["total"], data["previewPriority"]) == (1, 1, len(INCIDENT_IDS), False)
    first, = data["rows"]
    assert (first["incidentId"], first["queueMode"], first["queueState"]) == (INCIDENT_IDS[0], "ENFORCE", "ELIGIBLE")
    preview = client.get(path, params={"pageNum": 2, "pageSize": 1, "previewPriority": "true"})
    assert preview.status_code == 200
    preview_data = preview.json()["data"]
    assert preview_data["previewPriority"] is True
    second, = preview_data["rows"]
    assert (second["incidentId"], second["queueMode"], second["queueState"]) == (INCIDENT_IDS[1], "OBSERVE", "ELIGIBLE")
    invalid = client.get(path, params={"pageNum": 1, "pageSize": 1, "previewPriority": "invalid-marker"})
    assert invalid.status_code == 422
    assert "invalid-marker" not in invalid.text


def test_native_soc_search_and_historical_report_share_judgement_identity(client):
    incident_id = INCIDENT_IDS[0]
    root = "/correlate/incident"
    assert client.get(root, params={"judgeStatus": "NONE", "pageSize": 1}).json()["data"]["rows"][0]["incidentId"] == incident_id
    assert client.get(root, params={"createdFrom": "2026-10-16T01:00:00Z"}).json()["data"]["total"] == 0
    claim = client.post(f"{root}/{incident_id}/judgement/claim").json()["data"]
    judgement_id = claim["judgementId"]
    report_url = f"{root}/judgement/{judgement_id}/report"
    assert client.get(report_url).status_code == 404
    assert client.get(f"{root}/judge/pending").json()["data"]["rows"][0]["incidentId"] == INCIDENT_IDS[1]
    update = client.put(f"{root}/judgement/{judgement_id}/result", json={
        "runId": "run-fixture", "route": "full", "verdict": "误报", "confidence": 0.8,
        "summary": "模拟研判摘要", "validationStatus": "PASSED", "resultJson": {}, "reportHtml": "upload_marker",
    })
    assert update.status_code == 200
    search = client.get(root, params={"judgeStatus": "DONE", "judgeVerdict": "FALSE_POSITIVE", "minConfidence": 0.8})
    assert search.json()["data"]["total"] == 1
    other = client.get(f"{root}/{INCIDENT_IDS[1]}/judgements").json()["data"]
    assert other == {"records": [], "total": 0}
    row, = client.get(f"{root}/{incident_id}/judgements").json()["data"]["records"]
    body = client.get(report_url)
    assert body.headers["content-type"].startswith("text/html")
    assert row["judgementId"] == judgement_id and row["runId"] == "run-fixture"
    assert row["reportBytes"] == len(body.content)
    assert incident_id in body.text and judgement_id in body.text and "upload_marker" not in body.text


def test_native_soc_links_assets_path_and_dispatchable_firewall(client):
    def lookup(hostname):
        result = client.get("/soc/asset/list", params={"hostname": hostname}).json()
        assert result["code"] == 200 and result["total"] == 1
        asset, = result["rows"]
        return asset

    source, target = lookup("mock-app"), lookup("mock-db")
    query = {"srcIp": source["ip"], "dstIp": target["ip"], "includeNetworkPath": "true"}
    paths = client.get("/graph/path/query", params=query).json()["data"]["networkPath"]["candidates"]
    assert client.get("/graph/path/query", params={**query, "dstIp": "192.0.2.99"}).json()["data"]["networkPath"] is None
    firewall = lookup("mock-firewall")
    available = client.get("/admin/ingest/dispatch/dispatchable-devices", params={"configKind": "ACL", "operation": "ADD"})
    assert available.json()["data"] == [{"assetId": firewall["assetId"], "deviceId": str(firewall["assetId"])}]
    assert paths == [{"complete": True, "firewallVids": [f"asset:{firewall['assetId']}"]}]


def test_report_mcp_returns_real_download_from_same_record(client):
    arguments = {
        "businessId": "mock-run",
        "sourceModule": "threat-analysis",
        "revision": 1,
        "resultType": "report",
        "contentType": "text/html",
        "fileName": "report.html",
        "fileContentBase64": "PGgxPk9LPC9oMT4=",
    }
    result = rpc(client, "report", "tools/call", {"name": "save_persistence_result", "arguments": arguments})["result"]
    assert not result["isError"]
    data = json.loads(result["content"][0]["text"])["data"]
    assert data["id"]
    assert data["originalContentStored"] is False
    assert data["metadataStatus"] == "UNLINKED"
    assert urlsplit(data["downloadUrl"]).netloc == urlsplit(str(client.base_url)).netloc
    download = client.get(data["downloadUrl"])
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("text/html")
    assert "<html" in download.text
    assert "PGgxPk9LPC9oMT4=" not in download.text
    assert client.get("/reports/unknown-basic-record.html").status_code == 404


@pytest.mark.parametrize("native", [False, True], ids=["gateway", "native"])
def test_two_report_mcp_downloads_match_soc_run_metadata_without_reflecting_content(client, native):
    marker = "BASIC_MCP_UPLOAD_NOT_RETAINED"

    def soc(name, arguments):
        if native:
            if name == "ai_soc_correlate__create_incident_judgement_claim":
                response = client.post(f"/correlate/incident/{arguments['incidentId']}/judgement/claim")
            else:
                assert name == "ai_soc_correlate__update_incident_judgement_result"
                response = client.put(f"/correlate/incident/judgement/{arguments['judgementId']}/result",
                                      json=arguments["body"])
            assert response.status_code == 200
            assert response.json()["code"] == 200
            return response.json()["data"]
        path = f"/api/v1/mcp-resources/{SOC_TOOLS[name]['resource_id']}/tools/{name}/invoke"
        response = client.post(path, json={"arguments": arguments})
        assert response.status_code == 200
        return response.json()["result"]["data"]

    downloads = []
    for index, route in enumerate(("fast_classification", "five_source"), 1):
        run_id = f"run-00000000-0000-4000-8000-{index:012d}"
        incident_id = INCIDENT_IDS[index - 1]
        claim = soc("ai_soc_correlate__create_incident_judgement_claim", {"incidentId": incident_id})
        if native:
            assert client.post(f"/correlate/incident/{incident_id}/judgement/claim").status_code == 409
        soc("ai_soc_correlate__update_incident_judgement_result", {
            "judgementId": claim["judgementId"], "body": {"runId": run_id, "route": route, "verdict": "误报",
                "validationStatus": "passed", "summary": marker, "reportHtml": marker,
                "resultJson": {"detail": marker, "route": route, "run_id": run_id, "incident_id": incident_id}}})
        arguments = {"businessId": run_id, "sourceModule": "threat-analysis", "revision": 1,
                     "resultType": "report", "contentType": "text/html", "fileName": incident_id + "-" + run_id + ".html",
                     "fileContentBase64": base64.b64encode(("<article>" + marker + "</article>").encode()).decode()}
        response = rpc(client, "report", "tools/call", {"name": "save_persistence_result", "arguments": arguments})["result"]
        assert not response["isError"]
        assert json.loads(response["content"][0]["text"]) == response["structuredContent"]
        data = response["structuredContent"]["data"]
        assert data["metadataStatus"] == "LINKED"
        assert data["originalContentStored"] is False
        assert data["reportMetadata"] == {"kind": "threat_analysis", "runId": run_id, "incidentId": incident_id, "route": route}
        assert urlsplit(data["downloadUrl"]).netloc == urlsplit(str(client.base_url)).netloc
        download = client.get(data["downloadUrl"])
        assert download.status_code == 200
        assert download.headers["content-type"].startswith("text/html")
        assert all(value in download.text for value in (data["id"], run_id, incident_id, route))
        assert marker not in download.text and marker not in json.dumps(response)
        downloads.append(download.content)
    assert downloads[0] != downloads[1]


def test_http_errors_do_not_reflect_invalid_body(client):
    name = "ai_soc_master__get_soc_asset_by_asset_id"
    path = f"/api/v1/mcp-resources/{SOC_TOOLS[name]['resource_id']}/tools/{name}/invoke"
    response = client.post(path, json={"arguments": "basic-invalid-input-marker"})
    assert response.status_code == 422
    assert "basic-invalid-input-marker" not in response.text
    no_args_name = "ai_soc_detect__list_detect_whitelist"
    no_args_path = f"/api/v1/mcp-resources/{SOC_TOOLS[no_args_name]['resource_id']}/tools/{no_args_name}/invoke"
    response = client.post(no_args_path, json={})
    assert response.status_code == 422
    assert response.json() == {"detail": "arguments 必须是 JSON 对象。"}
    response = client.post(
        "/api/v1/emergency-actions/unknown-basic-operation/confirmations",
        content="basic-invalid-json-marker",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert "basic-invalid-json-marker" not in response.text
    assert client.get("/api/v1/emergency-actions/unknown-basic-operation/result").status_code == 404
