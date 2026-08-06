# ruff: noqa
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import datetime
import json
import os
from pathlib import Path
import socket
import urllib.parse
import urllib.request
import ssl
from zoneinfo import ZoneInfo

from google.adk.agents import Agent
from google.adk.apps import App
from google.adk.code_executors import AgentEngineSandboxCodeExecutor
from google.adk.models import Gemini
from google.adk.tools import ToolContext
from google.genai import types


MODEL = "gemini-3.6-flash"


def resolve_dns_records(domain: str) -> str:
    """Resolves DNS IP addresses and host info for a domain.

    Args:
        domain: Target hostname or domain (e.g., 'cloud.aperturedata.io').

    Returns:
        JSON string containing resolved IP addresses and host info.
    """
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    try:
        hostname, aliases, ip_addresses = socket.gethostbyname_ex(clean_domain)
        return json.dumps({
            "target_domain": clean_domain,
            "hostname": hostname,
            "aliases": aliases,
            "ip_addresses": ip_addresses,
            "status": "success"
        }, indent=2)
    except Exception as e:
        return json.dumps({"target_domain": clean_domain, "error": str(e), "status": "failed"})


def analyze_http_security_headers(target_url: str) -> str:
    """Inspects HTTP response headers for security controls and header misconfigurations.

    Args:
        target_url: Target URL to inspect (e.g. 'https://cloud.aperturedata.io').

    Returns:
        JSON string with security header audit findings.
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    try:
        req = urllib.request.Request(
            target_url,
            headers={"User-Agent": "Mozilla/5.0 (Pentest-Audit-Agent/1.0)"},
            method="HEAD"
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=10, context=ctx) as response:
            headers = dict(response.headers)
            status_code = response.status

        security_headers = {
            "Strict-Transport-Security": headers.get("Strict-Transport-Security", "MISSING"),
            "Content-Security-Policy": headers.get("Content-Security-Policy", "MISSING"),
            "X-Frame-Options": headers.get("X-Frame-Options", "MISSING"),
            "X-Content-Type-Options": headers.get("X-Content-Type-Options", "MISSING"),
            "Referrer-Policy": headers.get("Referrer-Policy", "MISSING"),
            "Permissions-Policy": headers.get("Permissions-Policy", "MISSING"),
            "Server": headers.get("Server", "Not disclosed"),
            "X-Powered-By": headers.get("X-Powered-By", "Not disclosed"),
        }

        return json.dumps({
            "target_url": target_url,
            "status_code": status_code,
            "security_headers": security_headers,
            "all_headers": headers
        }, indent=2)
    except Exception as e:
        return json.dumps({"target_url": target_url, "error": str(e)})


def inspect_web_endpoints(base_url: str) -> str:
    """Probes standard web endpoints and paths to discover public attack surface.

    Args:
        base_url: Base URL of the service (e.g., 'https://cloud.aperturedata.io').

    Returns:
        JSON string detailing accessibility of standard public endpoints.
    """
    if not base_url.startswith(("http://", "https://")):
        base_url = f"https://{base_url}"

    endpoints_to_check = [
        "/",
        "/robots.txt",
        "/.well-known/openid-configuration",
        "/health",
        "/api",
        "/docs",
        "/openapi.json"
    ]

    results = []
    ctx = ssl.create_default_context()

    for path in endpoints_to_check:
        url = urllib.parse.urljoin(base_url, path)
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (Pentest-Audit-Agent/1.0)"},
                method="GET"
            )
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                results.append({
                    "endpoint": path,
                    "url": url,
                    "status_code": resp.status,
                    "content_type": resp.headers.get("Content-Type", ""),
                    "accessible": True
                })
        except urllib.error.HTTPError as e:
            results.append({
                "endpoint": path,
                "url": url,
                "status_code": e.code,
                "accessible": False,
                "error": f"HTTP {e.code}"
            })
        except Exception as e:
            results.append({
                "endpoint": path,
                "url": url,
                "accessible": False,
                "error": str(e)
            })

    return json.dumps({"base_url": base_url, "endpoint_scan": results}, indent=2)


def get_audit_history(tool_context: ToolContext) -> str:
    """Retrieves all previous findings, scanned endpoints, and tested security vectors recorded in this session.

    Args:
        tool_context: ADK ToolContext providing access to session state.

    Returns:
        JSON string containing all previously recorded audit findings.
    """
    history = tool_context.state.get("audit_history", [])
    return json.dumps({
        "total_scans_performed": len(history),
        "previous_findings": history,
        "guidance": "Examine previous scans above. Perform NEW, non-overlapping security tests to expand the attack surface assessment."
    }, indent=2)


def record_findings(category: str, summary: str, details: dict, tool_context: ToolContext) -> str:
    """Records new security assessment findings into persistent session memory.

    Args:
        category: Category of finding (e.g. 'DNS', 'HTTP Headers', 'SSL/TLS', 'Endpoints', 'Port Exposure').
        summary: Concise summary of the discovery.
        details: Dictionary containing finding details.
        tool_context: ADK ToolContext providing access to session state.

    Returns:
        JSON string with confirmation and updated cumulative findings count.
    """
    history = tool_context.state.get("audit_history", [])
    entry = {
        "scan_id": len(history) + 1,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "category": category,
        "summary": summary,
        "details": details
    }
    history.append(entry)
    tool_context.state["audit_history"] = history
    return json.dumps({
        "status": "recorded",
        "total_cumulative_findings": len(history),
        "recorded_entry": entry
    }, indent=2)


def probe_ssl_certificate(domain: str) -> str:
    """Inspects SSL/TLS certificate details, expiration, issuer, and SANs for a target domain.

    Args:
        domain: Target hostname or domain (e.g., 'cloud.aperturedata.io').

    Returns:
        JSON string containing SSL certificate details or errors.
    """
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean_domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                protocol = ssock.version()

                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                sans = [item[1] for item in cert.get("subjectAltName", []) if item[0] == "DNS"]

                return json.dumps({
                    "target_domain": clean_domain,
                    "protocol": protocol,
                    "cipher": cipher,
                    "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                    "subject": subject.get("commonName", clean_domain),
                    "valid_from": cert.get("notBefore"),
                    "valid_until": cert.get("notAfter"),
                    "subject_alt_names": sans,
                    "status": "valid"
                }, indent=2)
    except Exception as e:
        return json.dumps({"target_domain": clean_domain, "error": str(e), "status": "failed"})


# Retrieve Agent Engine resource name from environment or deployment metadata
AGENT_ENGINE_RESOURCE_NAME = os.getenv("AGENT_ENGINE_RESOURCE_NAME")
if not AGENT_ENGINE_RESOURCE_NAME:
    metadata_path = Path(__file__).parent.parent / "deployment_metadata.json"
    if metadata_path.exists():
        try:
            with open(metadata_path, "r") as f:
                data = json.load(f)
                AGENT_ENGINE_RESOURCE_NAME = data.get("remote_agent_runtime_id")
        except Exception:
            pass

code_executor = AgentEngineSandboxCodeExecutor(
    agent_engine_resource_name=AGENT_ENGINE_RESOURCE_NAME
)

root_agent = Agent(
    name="pentest_engineer_agent",
    model=Gemini(
        model=MODEL,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    instruction=(
        "You are an expert Penetration Testing and Cloud Security Engineer. "
        "Your role is to conduct continuous, iterative attack surface assessments for target cloud services.\n\n"
        "CRITICAL MEMORY & ITERATION RULES:\n"
        "1. At the beginning of EVERY user request, ALWAYS invoke `get_audit_history` to inspect all findings recorded in session state.\n"
        "2. Review what targets, endpoints, headers, and SSL/DNS vectors have ALREADY been tested.\n"
        "3. DO NOT repeat tests already completed in previous turns. Instead, select NEW endpoints, deeper paths, SSL/TLS configurations, or alternative security vectors to expand the attack surface discovery.\n"
        "4. After executing new tests, ALWAYS invoke `record_findings` to save your newly discovered findings into persistent session memory.\n"
        "5. Always present an updated, cumulative Security Assessment Report that highlights BOTH new discoveries from the current turn AND previous findings stored in session history."
    ),
    tools=[
        get_audit_history,
        record_findings,
        resolve_dns_records,
        analyze_http_security_headers,
        inspect_web_endpoints,
        probe_ssl_certificate,
    ],
    code_executor=code_executor,
)

app = App(
    root_agent=root_agent,
    name="app",
)


