import http.client
import json


def sync_report(report_id: str) -> str:
    conn = http.client.HTTPConnection("reports.internal", 8080, timeout=10)
    try:
        body = json.dumps({"report_id": report_id, "action": "refresh"}).encode("utf-8")
        conn.request("POST", "/v1/reports/refresh", body=body, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        return response.read().decode("utf-8")
    finally:
        conn.close()
