"""Tools exercised through a real in-memory MCP client session (mocked HTTP)."""

import json

import httpx
import pytest
import respx
from mcp.shared.memory import create_connected_server_and_client_session

from strobes_mcp import server
from conftest import GQL, ORG, TASK


@pytest.fixture(autouse=True)
def fresh_session():
    server.SESSION.__init__()
    yield


async def call(tool, **args):
    async with create_connected_server_and_client_session(server.mcp._mcp_server) as s:
        res = await s.call_tool(tool, args)
        text = res.content[0].text if res.content else ""
        return res, (json.loads(text) if not res.isError else text)


def gql_router(handlers, seen=None):
    """Dispatch mocked GraphQL by root field; records request bodies in `seen`."""
    def handle(request):
        body = json.loads(request.content)
        if seen is not None:
            seen.append(body)
        for key, resp in handlers.items():
            if key in body["query"]:
                out = resp(body) if callable(resp) else resp
                return out if isinstance(out, httpx.Response) else httpx.Response(200, json=out)
        return httpx.Response(200, json={"errors": [{"message": "unmocked"}]})
    return handle


async def test_tool_catalog():
    async with create_connected_server_and_client_session(server.mcp._mcp_server) as s:
        init_tools = (await s.list_tools()).tools
        names = {t.name for t in init_tools}
        assert {"strobes_login", "list_findings", "get_finding", "update_findings", "update_assets",
                "create_engagement", "strobes_reference"} <= names
        for t in init_tools:
            assert t.annotations is not None and t.description, t.name
        by = {t.name: t.annotations for t in init_tools}
        assert by["list_findings"].readOnlyHint and not by["create_finding"].readOnlyHint
        assert by["update_findings"].destructiveHint
        reports = {"list_report_templates", "get_report_template", "preview_report",
                   "list_reports", "get_report"}
        assert reports <= names and all(by[n].readOnlyHint for n in reports)
        assert not by["generate_report"].readOnlyHint
        prompts = {p.name for p in (await s.list_prompts()).prompts}
        assert {"triage_findings", "asset_risk_summary"} <= prompts


async def test_requires_login():
    res, text = await call("list_findings")
    assert res.isError and "strobes_login" in text


@respx.mock
async def test_list_findings_builds_query_and_labels(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({"allBugs(": {"data": {"allBugs": {
        "hasNext": True, "objects": [{"id": "7", "title": "SQLi", "severity": 5, "state": 0,
                                      "bugLevel": 2, "asset": {"id": "3", "name": "app"}}]}}}}, seen))
    _, out = await call("list_findings", severity=["critical", "high"], open_only=True,
                        search_query="cvss >= 7")
    v = seen[0]["variables"]
    assert v["org"] == ORG
    assert v["q"] == "cvss >= 7 and severity in (5, 4) and state in (0, 1)"
    f = out["findings"][0]
    assert (f["severity"], f["state"], f["level"]) == ("critical", "new", "web")
    assert out["next_page"] == 2 and out["query"] == v["q"]


@respx.mock
async def test_state_codes_match_the_backend_model(signed_in):
    """Regression: the old server mapped 3=False positive etc.; the model says 3=Duplicate."""
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({"allBugs(": {"data": {"allBugs": {"objects": []}}}}, seen))
    await call("list_findings", state=["accepted_risk", "duplicate", "not_applicable"])
    assert seen[0]["variables"]["q"] == "state in (6, 3, 4)"


@respx.mock
async def test_get_finding_detail(signed_in):
    respx.post(GQL).mock(side_effect=gql_router({"allBugs(": {"data": {"allBugs": {"objects": [{
        "id": "42", "title": "XSS", "severity": 4, "state": 1, "bugLevel": 2,
        "description": "d", "cve": [{"cveId": "CVE-2024-1"}], "cwe": [{"cweId": "79", "type": "XSS"}],
        "bugTags": [{"name": "prod"}]}]}}}}))
    _, out = await call("get_finding", finding_id=42)
    assert out["cve"] == ["CVE-2024-1"] and out["cwe"] == ["CWE-79: XSS"] and out["tags"] == ["prod"]
    assert out["web_url"].endswith(f"/organizations/{ORG}/apps/ctem/findings/42")


@respx.mock
async def test_get_finding_not_found(signed_in):
    respx.post(GQL).mock(side_effect=gql_router({"allBugs(": {"data": {"allBugs": {"objects": []}}}}))
    res, text = await call("get_finding", finding_id=1)
    assert res.isError and "No finding with id 1" in text


@respx.mock
async def test_update_findings_checks_matches_first(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({
        "bugBulkUpdate(": {"data": {"bugBulkUpdate": {"bugs": [{"id": "1", "state": 2, "severity": 3}]}}},
        "allBugs(": {"data": {"allBugs": {"hasNext": False, "objects": [{"id": "1"}]}}},
    }, seen))
    _, out = await call("update_findings", search_query="id = 1", state="resolved",
                        confirm_seconds=0)
    mutation = next(b for b in seen if "bugBulkUpdate" in b["query"])
    assert mutation["variables"] == {"org": ORG, "q": "id = 1", "state": 2}
    assert out["submitted"] == 1


@respx.mock
async def test_update_findings_reports_applied_vs_pending(signed_in, monkeypatch):
    """Bulk updates are async server-side: only claim what actually changed."""
    async def no_sleep(*_a, **_k):
        return None
    monkeypatch.setattr(server, "_sleep", no_sleep)
    states = iter([0, 0, 2])  # still "new" twice, then resolved

    def bugs(body):
        if "id in (" in (body["variables"].get("q") or ""):
            return {"data": {"allBugs": {"objects": [{"id": "1", "state": next(states, 2),
                                                      "severity": 3}]}}}
        return {"data": {"allBugs": {"hasNext": False, "objects": [{"id": "1"}]}}}

    respx.post(GQL).mock(side_effect=gql_router({
        "bugBulkUpdate(": {"data": {"bugBulkUpdate": {"bugs": [{"id": "1", "state": 0, "severity": 3}]}}},
        "allBugs(": bugs}))
    _, out = await call("update_findings", search_query="id = 1", state="resolved",
                        confirm_seconds=30)
    assert out["applied"] == 1 and "pending" not in out
    assert out["updated"][0]["state"] == "resolved"

    states = iter([0] * 100)
    _, out = await call("update_findings", search_query="id = 1", state="resolved",
                        confirm_seconds=0)
    assert out["applied"] == 0 and out["pending"][0]["state"] == "new" and "approval" in out["note"]


@respx.mock
async def test_update_findings_refuses_large_or_empty_matches(signed_in):
    route = respx.post(GQL)
    route.mock(side_effect=gql_router({"allBugs(": {"data": {"allBugs": {"hasNext": True,
                                                                          "objects": [{"id": "1"}] * 200}}}}))
    res, text = await call("update_findings", search_query="severity = 1", state="resolved")
    assert res.isError and "allow_many" in text
    assert all("bugBulkUpdate" not in json.loads(c.request.content)["query"] for c in route.calls)

    route.mock(side_effect=gql_router({"allBugs(": {"data": {"allBugs": {"objects": []}}}}))
    res, text = await call("update_findings", search_query="id = 999", state="resolved")
    assert res.isError and "nothing changed" in text

    res, text = await call("update_findings", search_query="id = 1")
    assert res.isError and "at least one" in text


@respx.mock
async def test_create_finding_web_needs_endpoints_and_sends_level_json(signed_in):
    res, text = await call("create_finding", title="t", description="d", level="web",
                           asset_ids=[3])
    assert res.isError and "affected_endpoints" in text

    seen = []
    respx.post(GQL).mock(side_effect=gql_router({"bugCreate(": {"data": {"bugCreate": {"bug": {
        "id": "9", "title": "t", "severity": 4, "state": 0, "bugLevel": 2}}}}}, seen))
    _, out = await call("create_finding", title="t", description="d", level="web", asset_ids=[3],
                        severity="high", details={"affected_endpoints": ["https://a/x"]})
    v = seen[0]["variables"]
    assert v["level"] == 2 and v["severity"] == 4 and v["assets"] == [3]
    assert json.loads(v["web"]) == {"affected_endpoints": ["https://a/x"], "request": "",
                                    "response": ""}
    assert out["created"]["id"] == "9"


@respx.mock
async def test_list_assets_type_filter_and_labels(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({"allAssets(": {"data": {"allAssets": {
        "hasNext": False, "objects": [{"id": "1", "name": "app", "type": 1, "sensitivity": 4,
                                       "exposed": 1, "tags": [{"name": "prod"}]}]}}}}, seen))
    _, out = await call("list_assets", type=[1, 7], search_query="risk_score >= 70")
    assert seen[0]["variables"]["q"] == "risk_score >= 70 and type in (1, 7)"
    a = out["assets"][0]
    assert (a["type"], a["sensitivity"], a["exposure"], a["tags"]) == ("web", "critical", "high", ["prod"])


@respx.mock
async def test_comments_and_engagements(signed_in):
    respx.post(GQL).mock(side_effect=gql_router({
        "allComments(": {"data": {"allComments": {"totalCount": 1, "objects": [
            {"id": "1", "comment": "hi", "commentedBy": {"email": "a@b.c"}}]}}},
        "allEngagements(": {"data": {"allEngagements": {"totalCount": 1, "objects": [
            {"id": "e", "name": "Q3 pentest", "state": 2}]}}},
    }))
    _, out = await call("list_comments", finding_id=5)
    assert out["comments"][0]["by"] == "a@b.c"
    res, text = await call("list_comments")
    assert res.isError
    _, out = await call("list_engagements")
    assert out["engagements"][0]["state"] == "in_progress" and out["total"] == 1


@respx.mock
async def test_known_allbugs_backend_bug_is_explained(signed_in):
    respx.post(GQL).respond(200, json={"errors": [{"message": (
        "Field Bug.connector cannot be both deferred and traversed using select_related "
        "at the same time.")}], "data": {"allBugs": {"objects": None}}})
    res, text = await call("list_findings")
    assert res.isError and "known bug" in text


async def test_session_tools_refuse_remote_clients(signed_in, monkeypatch):
    monkeypatch.setenv("STROBES_MCP_TRANSPORT", "streamable-http")
    res, text = await call("strobes_logout")
    assert res.isError and "only available when the server runs locally" in text
    assert server.resolve_profile().complete


async def test_reference_is_offline():
    _, out = await call("strobes_reference")
    assert out["finding_state"]["3"] == "duplicate" and out["asset_exposure"]["1"] == "high"


@respx.mock
async def test_list_report_templates_merges_built_ins(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({
        "allTemplates(": {"data": {"allTemplates": {"totalCount": 1, "hasNext": False,
                                                    "objects": [{"id": "12", "templateName": "Acme pentest",
                                                                 "customFields": ["client"]}]}}},
        "defaultTemplates(": {"data": {"defaultTemplates": [
            {"id": 0, "name": "Technical Overview", "html": "", "type": 2, "custom_fields": []},
            {"id": -7, "name": "Executive Summary", "html": "", "type": 4, "custom_fields": []}]}},
    }, seen))
    _, out = await call("list_report_templates", search_query='template_name ~ "acme"')
    assert seen[0]["variables"]["q"] == 'template_name ~ "acme"'
    assert out["custom"] == [{"id": "12", "template_name": "Acme pentest",
                              "custom_fields": ["client"], "built_in": False}]
    assert [(t["id"], t["template_name"], t["built_in"]) for t in out["built_in"]] == [
        (0, "Technical Overview", True), (-7, "Executive Summary", True)]


@respx.mock
async def test_get_built_in_report_template(signed_in):
    respx.post(GQL).mock(side_effect=gql_router({"defaultTemplates(": {"data": {"defaultTemplates": [
        {"id": -7, "name": "Executive Summary", "html": "", "type": 4}]}}}))
    _, out = await call("get_report_template", template_id=-7)
    assert out["template_name"] == "Executive Summary"
    res, text = await call("get_report_template", template_id=-99)
    assert res.isError and "-99" in text


@respx.mock
async def test_generate_report_returns_export_id(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({"generateReport(": {"data": {"generateReport": {
        "reports": "Your report is getting generated.", "exportId": TASK,
        "passwordRequired": False}}}}, seen))
    _, out = await call("generate_report", template_id=-7, report_name="Q4 exec",
                        finding_query="severity = 5", custom_data={"custom": {"client": "Acme"}})
    v = seen[0]["variables"]
    assert (v["template"], v["name"], v["q"]) == (-7, "Q4 exec", "severity = 5")
    assert json.loads(v["custom"]) == {"custom": {"client": "Acme"}}
    assert "aq" not in v and "password" not in v
    assert out == {"export_id": TASK, "status": "pending",
                   "message": "Your report is getting generated.", "password_protected": False}


@respx.mock
async def test_get_report_status_and_download_link(signed_in):
    respx.post(GQL).mock(side_effect=gql_router({"downloadReport(": {"data": {"downloadReport": {
        "id": "5", "reportName": "Q4 exec", "exportId": TASK, "status": "2",
        "file": "/media/reports/q4.pdf", "hasPassword": False,
        "user": {"email": "me@acme.test"}, "template": {"id": "-7", "templateName": "Executive Summary"}}}}}))
    _, out = await call("get_report", export_id=TASK)
    assert out["status"] == "finished" and out["created_by"] == "me@acme.test"
    assert out["download_url"] == "https://acme.strobes.co/media/reports/q4.pdf"
    assert (out["template"], out["template_id"]) == ("Executive Summary", "-7")


@respx.mock
async def test_list_reports_pending_has_no_link(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({"allReports(": {"data": {"allReports": {
        "totalCount": 3, "hasNext": True, "objects": [
            {"id": "6", "reportName": "new", "exportId": TASK, "status": "0", "file": None}]}}}}, seen))
    _, out = await call("list_reports", page_size=1)
    assert seen[0]["variables"] == {"org": ORG, "page": 1, "size": 1}
    r = out["reports"][0]
    assert r["status"] == "pending" and "download_url" not in r
    assert out["total"] == 3 and out["next_page"] == 2


@respx.mock
async def test_report_permission_error_surfaces(signed_in):
    respx.post(GQL).mock(side_effect=gql_router({"generateReport(": {"errors": [{"message": (
        "You don't have permission to perform this action. Required permission: REPORT_WRITE.")}]}}))
    res, text = await call("generate_report", template_id=0, report_name="x")
    assert res.isError and "REPORT_WRITE" in text


FONT = "@font-face{src:url(data:font/woff2;base64," + "A" * 300000 + ")}"


@respx.mock
async def test_preview_report_returns_text_not_fonts(signed_in):
    page = (f"<meta charset='utf-8'><style>{FONT}</style><script>var x = 1;</script>"
            "<h1>Executive Summary</h1><p>Open criticals:&nbsp;<b>12</b></p>"
            "<table><tr><td>SQL injection</td></tr></table>")
    respx.post(GQL).mock(side_effect=gql_router({"previewReport(": {"data": {"previewReport": page}}}))
    _, out = await call("preview_report", template_id=-7, report_name="x")
    assert out["text"] == "Executive Summary\nOpen criticals:\n12\nSQL injection"
    assert out["truncated"] is False and out["html_length"] == len(page)


@respx.mock
async def test_template_html_drops_styles_and_embedded_fonts(signed_in):
    html = (f"<style>{FONT}</style><img src=\"data:image/png;base64,{'B' * 5000}\">"
            "<h1>{{ report_name }}</h1>{% for b in bugs %}<p>{{ b.title }}</p>{% endfor %}")
    respx.post(GQL).mock(side_effect=gql_router({"allTemplates(": {"data": {"allTemplates": {
        "objects": [{"id": "5", "templateName": "Acme", "html": html}]}}}}))
    _, out = await call("get_report_template", template_id=5, include_html=True)
    assert out["html"] == ('<img src="data:…"><h1>{{ report_name }}</h1>'
                           "{% for b in bugs %}<p>{{ b.title }}</p>{% endfor %}")
    assert out["html_truncated"] is False


@respx.mock
async def test_engagements_report_custom_statuses(signed_in):
    respx.post(GQL).mock(side_effect=gql_router({
        "allEngagements(": {"data": {"allEngagements": {"totalCount": 3, "objects": [
            {"id": "a", "state": 0, "parentState": 0, "customStatus": {"id": "11", "status": "Triage"}},
            {"id": "b", "state": 0, "parentState": 2, "customStatus": {"id": "12", "status": "Waiting"}},
            {"id": "c", "state": 4, "parentState": 0, "customStatus": None}]}}},
    }))
    _, out = await call("list_engagements")
    a, b, c = out["engagements"]
    assert (a["state"], a["custom_status_id"], a["parent_state"]) == ("Triage", 11, "open")
    assert (b["state"], b["custom_status_id"], b["parent_state"]) == ("Waiting", 12, "on_hold")
    assert c["state"] == "completed" and "custom_status_id" not in c
    assert all("custom_status" not in e for e in out["engagements"])


@respx.mock
async def test_update_engagement_sets_custom_status_or_state(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({
        "updateEngagement(": {"data": {"updateEngagement": {"engagement": [
            {"id": "e", "state": 0, "parentState": 0, "customStatus": {"id": "11", "status": "Triage"}}]}}},
    }, seen))
    _, out = await call("update_engagement", engagement_id=ORG, custom_status_id=11)
    assert seen[-1]["variables"]["customStatus"] == 11 and "state" not in seen[-1]["variables"]
    assert out["updated"]["state"] == "Triage" and out["updated"]["custom_status_id"] == 11
    await call("update_engagement", engagement_id=ORG, state="on_hold")
    assert seen[-1]["variables"]["state"] == 7 and "customStatus" not in seen[-1]["variables"]
    assert all("$fields" not in b["query"] for b in seen)  # works on older servers
    for args, message in (({}, "at least one"),
                          ({"state": "new", "custom_status_id": 11}, "not both")):
        res, text = await call("update_engagement", engagement_id=ORG, **args)
        assert res.isError and message in text
    assert len(seen) == 2


# ---------------------------------------------------------------- custom fields
CREATE = {
    "create_asset": ("createAsset", "asset", {"name": "a", "type": 1}, "customFields"),
    "create_finding": ("bugCreate", "bug", {"title": "t", "description": "d", "level": "code",
                                            "asset_ids": [3]}, "customFields"),
    "create_engagement": ("createEngagement", "engagement", {
        "name": "e", "scheduled_date": "2027-01-01", "delivery_date": "2027-02-01",
        "subscribed_services": ["agentic:web-app"]}, "fields"),
}


@respx.mock
@pytest.mark.parametrize("tool", CREATE)
async def test_create_sends_custom_fields_and_flags_ignored_slugs(signed_in, tool):
    root, key, args, variable = CREATE[tool]
    seen = []
    # engagements return `fields` as a JSON string, the others as an object
    saved = {"owner": "ana"}
    saved = json.dumps(saved) if key == "engagement" else saved
    respx.post(GQL).mock(side_effect=gql_router(
        {f"{root}(": {"data": {root: {key: {"id": "1", "fields": saved}}}}}, seen))
    _, out = await call(tool, **args, custom_fields={"owner": "ana", "typo": 1})
    sent = seen[0]["variables"][variable]
    assert (json.loads(sent) if isinstance(sent, str) else sent) == {"owner": "ana", "typo": 1}
    assert out["created"]["custom_fields"] == {"owner": "ana"}
    assert out["custom_fields_not_saved"] == ["typo"]

    _, out = await call(tool, **args)
    assert "custom_fields_not_saved" not in out


UPDATE = {
    "update_assets": ("allAssets", "bulkUpdateAssetCustomFieldMutation", "asset"),
    "update_findings": ("allBugs", "bugBulkUpdateCustomFields", "bugs"),
}


@respx.mock
@pytest.mark.parametrize("tool", UPDATE)
async def test_bulk_custom_field_update(signed_in, tool):
    listing, root, key = UPDATE[tool]
    seen = []
    rows = [{"id": "1", "fields": {"owner": "ana", "kept": "x"}}]
    match = {"data": {listing: {"hasNext": False, "objects": [{"id": "1"}]}}}
    route = respx.post(GQL)
    route.mock(side_effect=gql_router(
        {f"{root}(": {"data": {root: {key: rows}}}, f"{listing}(": match}, seen))
    _, out = await call(tool, search_query="id = 1", custom_fields={"owner": "ana"})
    assert seen[-1]["variables"] == {"org": ORG, "q": "id = 1", "fields": {"owner": "ana"}}
    assert out["applied"] == 1 and "custom_fields_not_saved" not in out
    assert out["updated"][0]["custom_fields"] == {"owner": "ana", "kept": "x"}

    # large matches return no records: say queued, never claim they were applied
    route.mock(side_effect=gql_router(
        {f"{root}(": {"data": {root: {key: []}}}, f"{listing}(": match}))
    _, out = await call(tool, search_query="id = 1", custom_fields={"owner": "ana"})
    assert out["status"] == "queued" and "applied" not in out


@respx.mock
@pytest.mark.parametrize("sent,held,flagged", [
    ({"risk": 0}, {"risk": 5}, ["risk"]),                    # dropped: old value still there
    ({"risk": 0}, {"risk": 0}, []),
    ({"risk": "3"}, {"risk": 3}, []),                        # stored as a number
    ({"env": "prod"}, {"env": "Prod"}, []),                  # option casing
    ({"env": "prod"}, {"env": "Staging"}, ["env"]),
    ({"teams": ["a", "typo"]}, {"teams": ["A"]}, ["teams"]),  # an option was dropped
    ({"teams": "a,b"}, {"teams": ["A", "B"]}, []),
    ({"teams": ["typo"]}, {}, ["teams"]),                    # wiped
    ({"due": "01/02/2027"}, {"due": "2027-01-02"}, []),      # dates are reformatted
    ({"live": "true"}, {"live": True}, []),
    ({"owners": [7]}, {"owners": [{"id": 7, "email": "a@b.co"}]}, []),
])
async def test_bulk_custom_field_update_compares_saved_values(signed_in, sent, held, flagged):
    match = {"data": {"allAssets": {"hasNext": False, "objects": [{"id": "1"}]}}}
    root = "bulkUpdateAssetCustomFieldMutation"
    respx.post(GQL).mock(side_effect=gql_router(
        {f"{root}(": {"data": {root: {"asset": [{"id": "1", "fields": held}]}}},
         "allAssets(": match}))
    _, out = await call("update_assets", search_query="id = 1", custom_fields=sent)
    assert out.get("custom_fields_not_saved", []) == flagged


@respx.mock
async def test_update_findings_reports_queued_with_match_count(signed_in):
    root = "bugBulkUpdateCustomFields"
    match = {"data": {"allBugs": {"hasNext": False, "objects": [{"id": "1"}]}}}
    respx.post(GQL).mock(side_effect=gql_router(
        {f"{root}(": {"data": {root: {"bugs": [], "matchedCount": 150, "queued": True}}},
         "allBugs(": match}))
    _, out = await call("update_findings", search_query="id > 0", custom_fields={"a": "b"})
    assert (out["status"], out["matched"]) == ("queued", 150) and "applied" not in out


@respx.mock
@pytest.mark.parametrize("tool", UPDATE)
async def test_bulk_custom_field_update_refuses_unsafe_input(signed_in, tool):
    listing, root, _ = UPDATE[tool]
    seen = []
    route = respx.post(GQL)
    many = {"data": {listing: {"hasNext": True, "objects": [{"id": "1"}]}}}
    none = {"data": {listing: {"objects": []}}}
    for response, args, message in (
            (many, {"search_query": "id > 0", "custom_fields": {"a": 1}}, "allow_many"),
            (none, {"search_query": "id = 0", "custom_fields": {"a": 1}}, "nothing changed"),
            (many, {"search_query": " ", "custom_fields": {"a": 1}}, "must not be empty"),
            (many, {"search_query": "id = 1", "custom_fields": {}}, "at least one field"),
            (many, {"search_query": "id = 1", "custom_fields": {"a": ""}}, "can't clear")):
        route.mock(side_effect=gql_router({f"{listing}(": response}, seen))
        res, text = await call(tool, **args)
        assert res.isError and message in text, text
    assert all(root not in b["query"] for b in seen)


async def test_update_findings_keeps_custom_fields_separate(signed_in):
    res, text = await call("update_findings", search_query="id = 1", state="resolved",
                           custom_fields={"a": 1})
    assert res.isError and "separate call" in text


@respx.mock
async def test_update_engagement_custom_fields(signed_in):
    seen = []
    route = respx.post(GQL)
    route.mock(side_effect=gql_router({"updateEngagement(": {"data": {"updateEngagement": {
        "engagement": [{"id": "e", "state": 2, "fields": '{"owner": "ana", "go": false}'}]}}}}, seen))
    _, out = await call("update_engagement", engagement_id=ORG, state="in_progress",
                        custom_fields={"go": False})
    v = seen[0]["variables"]
    assert v["state"] == 2 and json.loads(v["fields"]) == {"go": False}
    assert out == {"updated": {"id": "e", "state": "in_progress",
                               "custom_fields": {"owner": "ana", "go": False}}}

    route.mock(side_effect=gql_router({"updateEngagement(": httpx.Response(400, json={"errors": [
        {"message": "Unknown argument 'fields' on field 'Mutation.updateEngagement'."}]})}))
    res, text = await call("update_engagement", engagement_id=ORG, custom_fields={"go": True})
    assert res.isError and "older than strobes-mcp expects" in text


@respx.mock
async def test_list_custom_fields(signed_in):
    seen = []
    respx.post(GQL).mock(side_effect=gql_router({"customFields(": {"data": {"customFields": [
        {"slug": "poc", "name": "PoC", "description": None, "fieldType": "Choice",
         "options": ["Yes", "No"], "isRequired": True, "isEditable": True},
        {"slug": "ai", "name": "AI", "fieldType": "AI", "options": [], "isRequired": False,
         "isEditable": False}]}}}, seen))
    _, out = await call("list_custom_fields", object="finding")
    assert seen[0]["variables"] == {"org": ORG, "module": "FINDING"}
    assert out == {"object": "finding", "count": 2, "custom_fields": [
        {"slug": "poc", "name": "PoC", "type": "Choice", "options": ["Yes", "No"],
         "required": True, "editable": True},
        {"slug": "ai", "name": "AI", "type": "AI", "required": False, "editable": False}]}
