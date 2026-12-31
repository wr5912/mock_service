"""SOC 固定取证链的正常运维样例和研判状态模拟。"""
from copy import deepcopy
from datetime import datetime, timezone
from html import escape
import re

from .state import ASSETS, HTML, INCIDENT_IDS, MockError, STATE, asset, digest, identifier


EVENT_TIME = "2026-10-15T01:00:00Z"
ALERT_IDS = tuple(f"MOCK-ALERT-{index:06d}" for index in range(1, len(INCIDENT_IDS) + 1))
JUDGE_STATUS = {"CLAIMED": "IN_PROGRESS", "COMPLETED": "DONE", "FAILED": "FAILED"}
VERDICTS = {"误报": "FALSE_POSITIVE", "真实告警": "TRUE_POSITIVE", "可疑": "SUSPICIOUS"}


def incident(incident_id):
    if incident_id not in INCIDENT_IDS:
        raise MockError(404, "未找到对应模拟事件")
    index = INCIDENT_IDS.index(incident_id)
    row = ASSETS[index % 2]
    claim = STATE["claims"].get(incident_id, {})
    return {"incidentId": incident_id, "id": incident_id, "title": "例行运维检查测试事件",
            "description": "测试资产例行检查产生的基础记录，设备状态正常。",
            "severity": "LOW", "status": "OPEN", "affectedAssetId": row["assetId"],
            "incidentType": "HEALTH_CHECK", "source": "MOCK", "createdTime": EVENT_TIME,
            "judgeStatus": JUDGE_STATUS.get(claim.get("status"), "NONE"), **claim.get("judgement", {}),
            "targetIp": row["ip"], "contributingAlertsJson": [ALERT_IDS[index]],
            "firstSeenTime": EVENT_TIME, "lastSeenTime": EVENT_TIME,
            "ruleId": 1, "entitiesJson": [{"type": "ASSET", "assetId": row["assetId"]},
                                          {"type": "IP", "value": row["ip"]}]}


def alert(alert_id):
    if alert_id not in ALERT_IDS:
        raise MockError(404, "未找到对应模拟告警")
    row = ASSETS[ALERT_IDS.index(alert_id) % 2]
    return {"alert_id": alert_id, "id": alert_id, "title": "正常运维测试告警",
            "description": "例行健康检查的基础测试数据。", "severity": "LOW", "rule_id": 1,
            "affected_asset_id": row["assetId"], "affectedAssetId": row["assetId"],
            "created_at": EVENT_TIME, "alert_type": "HEALTH_CHECK", "destination_ip": row["ip"],
            "ocsf": {"activity_name": "例行健康检查", "class_name": "设备状态",
                     "metadata": {"original_time": EVENT_TIME, "product": {"name": "基础模拟服务"}},
                     "device": {"uid": str(row["assetId"]), "ip": row["ip"], "hostname": row["hostname"]}}}


def context(kind, value):
    row = asset(value)
    if kind == "asset":
        return row
    if kind == "importance":
        return {"assetId": row["assetId"], "importance": "NORMAL", "score": 1}
    if kind == "business":
        return [{"id": "mock-business", "name": "测试业务系统", "assetId": row["assetId"]}]
    if kind == "bindings":
        return [{"id": "mock-collector", "assetId": row["assetId"], "name": "测试采集器", "status": "ONLINE"}]
    if kind == "topology":
        return {"nodes": [row], "edges": [], "assetId": row["assetId"]}
    if kind == "accounts":
        return [{"account": "mock-operator", "assetId": row["assetId"]}]
    return []


def page_rows(rows, args):
    size = args.get("pageSize", 20)
    page = args.get("pageNum", 1)
    if not 1 <= size <= 100 or page < 1:
        raise MockError(422, "模拟分页参数无效")
    return {"rows": rows[(page - 1) * size:page * size], "total": len(rows), "pageNum": page, "pageSize": size}


def asset_page(args):
    query = args.get("keyword", "").casefold()
    filters = ("ip", "hostname", "source", "layerId", "online", "assetType", "vendor", "status",
               "techStatus", "deptId", "collectionStatus", "collectAnomaly", "hostAssetId", "bizAssociation")
    rows = [deepcopy(row) for row in ASSETS
            if all(str(row.get(key)).casefold() == str(args[key]).casefold() for key in filters if key in args)
            and any(query in str(row[key]).casefold() for key in ("assetId", "name", "hostname", "ip"))]
    field = args.get("sortField", "assetId")
    if field in {"assetId", "name", "hostname", "ip"}:
        rows.sort(key=lambda row: row[field], reverse=args.get("sortOrder", "").lower() in {"desc", "descending"})
    return page_rows(rows, args)


def incident_page(args):
    def time_arg(key):
        try:
            value = datetime.fromisoformat(args[key])
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        except ValueError:
            raise MockError(422, "模拟事件查询的时间格式无效") from None

    created = datetime.fromisoformat(EVENT_TIME)
    if ("createdFrom" in args and time_arg("createdFrom") > created
            or "createdTo" in args and time_arg("createdTo") < created):
        return page_rows([], args)
    filters = ("status", "severity", "incidentType", "source", "judgeStatus", "judgeVerdict", "judgeValidationStatus")
    rows = [incident(key) for key in INCIDENT_IDS]
    rows = [row for row in rows if all(row.get(key) == args[key] for key in filters if key in args)
            and ("minConfidence" not in args and "maxConfidence" not in args
                 or args.get("minConfidence", 0) <= row.get("confidence", -1) <= args.get("maxConfidence", 1))]
    if args.get("orderBy", "").endswith("desc"):
        rows.reverse()
    return page_rows(rows, args)


def history_record(claim):
    return {**{key: claim[key] for key in ("judgementId", "incidentId", "status")},
            "runId": claim.get("runId"), "verdict": claim.get("judgement", {}).get("judgeVerdict"),
            "reportBytes": len(claim.get("report", "").encode("utf-8"))}


def soc_data(tool_name, args):
    suffix = tool_name.split("__", 1)[1]
    if suffix == "get_correlate_incident_by_incident_id":
        return incident(args["incidentId"])
    if suffix == "get_correlate_incident":
        return incident_page(args)
    if suffix == "get_correlate_incident_judgements":
        incident_id = args["incidentId"]
        incident(incident_id)
        claim = STATE["claims"].get(incident_id)
        records = [history_record(claim)] if claim else []
        return {"records": records, "total": len(records)}
    if suffix == "get_correlate_incident_judgement_report":
        report = next((claim.get("report") for claim in STATE["claims"].values()
                       if claim["judgementId"] == args["judgementId"]), None)
        if report is None:
            raise MockError(404, "未找到对应模拟研判报告")
        return report
    if suffix == "get_detect_alert_by_alert_id":
        return alert(args["alertId"])
    if suffix == "list_detect_whitelist":
        return [{"whitelistId": "mock-whitelist-1", "type": "ASSET_ID", "value": "9106",
                 "enabled": True, "scopeRuleIds": [], "description": "正常测试资产"}]
    if suffix == "get_correlate_threat_intel":
        return {"rows": [], "total": 0}
    if suffix == "get_correlate_intel_check":
        return {"hit": False, "matched": False, "items": []}
    if suffix == "get_correlate_reasoning_rules_by_rule_id":
        if args["ruleId"] != 1:
            raise MockError(404, "未找到对应模拟规则")
        return {"id": 1, "name": "例行运维检查", "description": "核对测试资产的健康检查记录。"}
    kinds = {"get_soc_asset_by_asset_id": "asset", "get_soc_asset_importance": "importance",
             "get_soc_asset_biz_systems": "business", "get_ingest_devices_by_asset_by_asset_id": "bindings",
             "get_graph_enrich_topology_by_asset_id": "topology", "get_graph_identity_asset_accounts": "accounts"}
    if suffix in kinds:
        return context(kinds[suffix], args["assetId"])
    if suffix == "list_soc_asset":
        return asset_page(args)
    if suffix == "get_graph_path_query":
        pair = {args["srcIp"], args["dstIp"]}
        known = pair == {ASSETS[0]["ip"], ASSETS[1]["ip"]}
        return {"networkPath": {"candidates": [{"firewallVids": [f"asset:{ASSETS[2]['assetId']}"], "complete": True}]}
                if known and args.get("includeNetworkPath", True) else None,
                "trafficEvidence": [] if args.get("includeTrafficEvidence") else None}
    if suffix == "get_ingest_dispatch_dispatchable_devices":
        if args["configKind"].upper() != "ACL" or args.get("operation", "ADD").upper() != "ADD":
            return []
        firewall = ASSETS[2]
        return [{"assetId": firewall["assetId"], "deviceId": str(firewall["assetId"])}]
    if suffix == "search_event":
        return {"hits": [], "total": 0}
    if suffix in {"get_graph_lm_login_sequence", "get_graph_flow_host_pair_ports"}:
        return []
    if suffix == "get_correlate_incident_judge_pending":
        preview = args.get("previewPriority", False)
        mode = "OBSERVE" if preview else "ENFORCE"
        rows = [{"incidentId": key, "title": "例行运维检查测试事件", "queueMode": mode, "queueState": "ELIGIBLE",
                 "incidentType": "HEALTH_CHECK", "severity": "LOW", "createdTime": EVENT_TIME,
                 "judgeStatus": "PENDING" if index == 1 else "NONE",
                 "queueReason": "LEASE_RECOVERY" if index == 1 else "FIRST_JUDGEMENT"}
                for index, key in enumerate(INCIDENT_IDS) if key not in STATE["claims"]]
        return {**page_rows(rows, args), "previewPriority": preview}
    if suffix == "create_incident_judgement_claim":
        incident_id = args["incidentId"]
        incident(incident_id)
        if incident_id in STATE["claims"]:
            raise MockError(409, "该模拟事件已认领")
        claim = {"incidentId": incident_id, "judgementId": identifier("judgement_"), "status": "CLAIMED"}
        STATE["claims"][incident_id] = claim
        return deepcopy(claim)
    if suffix in {"update_incident_judgement_result", "create_correlate_incident_judgement_fail"}:
        judgement_id = args["judgementId"]
        claim = next((value for value in STATE["claims"].values() if value["judgementId"] == judgement_id), None)
        if claim is None:
            raise MockError(404, "未找到对应模拟认领记录")
        body = args["body"]
        run_id = body.get("runId", "")
        if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", run_id):
            raise MockError(422, "模拟回写缺少有效运行标识")
        key = (judgement_id, run_id)
        fingerprint = digest({"tool": tool_name, "body": body})
        previous = STATE["writebacks"].get(key)
        if previous:
            if previous["digest"] != fingerprint:
                raise MockError(409, "同一模拟研判运行的结果不能覆盖")
            return {**deepcopy(previous["result"]), "replayed": True}
        if claim["status"] != "CLAIMED":
            raise MockError(409, "该模拟认领已完成回写")
        status = "COMPLETED" if suffix == "update_incident_judgement_result" else "FAILED"
        claim.update(status=status, runId=run_id)
        if status == "COMPLETED":
            judgement = claim["judgement"] = {}
            verdict, validation = body.get("verdict"), body.get("validationStatus")
            if verdict in VERDICTS:
                judgement["judgeVerdict"] = VERDICTS[verdict]
            if validation in {"passed", "passed_with_warnings", "failed", "not_applicable_fast_classification"}:
                judgement["judgeValidationStatus"] = validation
            confidence = body.get("confidence")
            if type(confidence) in (int, float) and 0 <= confidence <= 1:
                judgement["confidence"] = confidence
            metadata = {"incidentId": claim["incidentId"], "judgementId": judgement_id, "runId": run_id, **judgement}
            claim["report"] = HTML.format(metadata="".join(
                f"<dt>{key}</dt><dd>{escape(str(value))}</dd>" for key, value in metadata.items()))
        result = {"judgementId": judgement_id, "incidentId": claim["incidentId"], "runId": run_id,
                  "status": status, "replayed": False, "simulated": True}
        # 仅保留报告需要的路径枚举；正文、summary 与 resultJson 均不留存。
        route = body.get("route")
        STATE["writebacks"][key] = {"digest": fingerprint, "result": result,
                                    "report_route": route if isinstance(route, str) and route in {"fast_classification", "five_source"} else None}
        return deepcopy(result)
    raise MockError(404, "未找到对应模拟工具")
