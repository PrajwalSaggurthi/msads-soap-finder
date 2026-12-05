"""Declarative rule registry and pattern tables for msads-migrate."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Tuple

DOC_OVERVIEW = "https://learn.microsoft.com/en-us/advertising/guides/migrate-to-rest"
DOC_CSHARP = "https://learn.microsoft.com/en-us/advertising/guides/upgrade-csharp-sdk"
DOC_JAVA = "https://learn.microsoft.com/en-us/advertising/guides/upgrade-java-sdk"
DOC_PYTHON = "https://learn.microsoft.com/en-us/advertising/guides/python-sdk-migration-soap-to-rest"
DOC_PHP = "https://learn.microsoft.com/en-us/advertising/guides/php-sdk-migration-soap-to-rest"

LANGUAGE_LABELS: Dict[str, str] = {
    "python": "Python",
    "dotnet": ".NET",
    "java": "Java",
    "php": "PHP",
    "raw": "Raw HTTP",
}


@dataclass(frozen=True)
class RuleMeta:
    """Metadata for a scanner rule (used by reporting and SARIF output)."""

    rule_id: str
    default_severity: str
    language: str
    short_description: str
    message: str
    fix: str
    doc: str


@dataclass(frozen=True)
class LineRule:
    """Table-driven single-line regex rule."""

    rule_id: str
    severity: str
    language: str
    extensions: Optional[Tuple[str, ...]]
    pattern: Pattern[str]
    file_contains: Optional[Tuple[str, bool]]  # (substring, case_insensitive)
    message: str
    fix: str
    doc: str


RULE_LIST: List[RuleMeta] = [
    # Dependency rules
    RuleMeta(
        rule_id="DEP-PY-BINGADS",
        default_severity="blocker",
        language="python",
        short_description="Legacy SOAP Python package 'bingads' dependency",
        message="Python package 'bingads' uses the SOAP API (scheduled for full deprecation on January 31, 2027).",
        fix="replace with msads (same version line 13.0.x) and follow the Python migration guide",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="DEP-PY-MSADS",
        default_severity="ok",
        language="python",
        short_description="REST Python package 'msads' dependency",
        message="Python package 'msads' uses the JSON REST API.",
        fix="No package change needed; verify code does not call removed suds/SOAP helpers.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="DEP-PY-SUDS",
        default_severity="fix",
        language="python",
        short_description="SOAP client dependency (suds / suds-jurko / suds-community)",
        message="Legacy suds SOAP library dependency detected; msads removes suds and uses pydantic + urllib3/requests.",
        fix="Remove suds/suds-jurko/suds-community dependency after migrating to msads.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="DEP-NET-SDK",
        default_severity="blocker",
        language="dotnet",
        short_description="Microsoft.BingAds.SDK version check (< 13.0.22 uses SOAP)",
        message="Microsoft.BingAds.SDK switched from SOAP to REST in version 13.0.22.",
        fix="Upgrade Microsoft.BingAds.SDK to 13.0.22 or later (latest 13.0.31).",
        doc=DOC_CSHARP,
    ),
    RuleMeta(
        rule_id="DEP-JAVA-SDK",
        default_severity="blocker",
        language="java",
        short_description="com.microsoft.bingads:microsoft.bingads version check (< 13.0.22 uses SOAP)",
        message="com.microsoft.bingads:microsoft.bingads switched from SOAP to REST in version 13.0.22.",
        fix="Upgrade com.microsoft.bingads:microsoft.bingads to 13.0.22 or later (latest 13.0.31).",
        doc=DOC_JAVA,
    ),
    RuleMeta(
        rule_id="DEP-PHP-BINGADS",
        default_severity="blocker",
        language="php",
        short_description="Legacy SOAP PHP package 'microsoft/bingads' dependency",
        message="Composer package 'microsoft/bingads' uses the SOAP API (scheduled for full deprecation on January 31, 2027).",
        fix="Replace microsoft/bingads with microsoft/msads (PHP ^7.4||^8.0, guzzle 7, no ext-soap).",
        doc=DOC_PHP,
    ),
    RuleMeta(
        rule_id="DEP-PHP-MSADS",
        default_severity="ok",
        language="php",
        short_description="REST PHP package 'microsoft/msads' dependency",
        message="Composer package 'microsoft/msads' uses the JSON REST API.",
        fix="No package change needed.",
        doc=DOC_PHP,
    ),
    # Raw HTTP / SOAP rules
    RuleMeta(
        rule_id="RAW-SOAP-ENDPOINT",
        default_severity="blocker",
        language="raw",
        short_description="Microsoft Advertising SOAP .svc endpoint URL",
        message="Direct SOAP .svc endpoint URL will stop working after January 31, 2027.",
        fix="Replace SOAP .svc endpoint with the REST host (same hostname without /Api/...svc; see API reference documentation).",
        doc=DOC_OVERVIEW,
    ),
    RuleMeta(
        rule_id="RAW-SOAP-ACTION",
        default_severity="blocker",
        language="raw",
        short_description="SOAPAction header targeting bingads.microsoft.com",
        message="SOAPAction HTTP header is specific to SOAP XML requests and will fail on REST endpoints.",
        fix="Remove SOAPAction header and migrate request/response payloads to JSON REST.",
        doc=DOC_OVERVIEW,
    ),
    RuleMeta(
        rule_id="RAW-AUTH-HEADER",
        default_severity="review",
        language="raw",
        short_description="AuthenticationToken header in bingads.microsoft.com integration",
        message="AuthenticationToken header is used by SOAP; REST endpoints use Authorization: Bearer <token>.",
        fix="Replace AuthenticationToken header with Authorization: Bearer <token>.",
        doc=DOC_OVERVIEW,
    ),
    # Python code rules
    RuleMeta(
        rule_id="PY-SUDS-IMPORT",
        default_severity="fix",
        language="python",
        short_description="Python suds import or WebFault usage",
        message="suds and WebFault are removed in the msads REST package.",
        fix="Remove suds imports and catch openapi_client.exceptions.ApiException instead of WebFault.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-SET-NONE",
        default_severity="fix",
        language="python",
        short_description="Removed set_elements_to_none(...) helper",
        message="set_elements_to_none(...) was removed in msads.",
        fix="Remove set_elements_to_none(...) calls.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-NS-PREFIX",
        default_severity="fix",
        language="python",
        short_description="SOAP namespace prefix in factory.create('ns<digits>:...')",
        message="XML namespace prefixes (ns0:, ns3:, etc.) are removed in msads REST models.",
        fix="Remove namespace prefix and instantiate openapi_client model classes or plain lists directly.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-ARRAYOF",
        default_severity="fix",
        language="python",
        short_description="SOAP ArrayOf* factory wrapper",
        message="factory.create('ArrayOf...') SOAP wrapper types are replaced by plain Python lists.",
        fix="Replace factory.create('ArrayOf...') + .append(...) with a plain Python list [...].",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-RESP-WRAPPER",
        default_severity="fix",
        language="python",
        short_description="SOAP array wrapper subscript on response attribute",
        message="SOAP response array wrappers (e.g. response.CampaignIds['long']) are removed in msads.",
        fix="Access the response field directly without the wrapper key (e.g. response.CampaignIds).",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-SOAP-CLIENT",
        default_severity="fix",
        language="python",
        short_description="ServiceClient.soap_client attribute access",
        message="client.soap_client was renamed to client._api in msads.",
        fix="Replace .soap_client with ._api (or call ServiceClient methods directly).",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-SUDS-OPTS",
        default_severity="fix",
        language="python",
        short_description="Removed suds options (timeout= / cache=) in ServiceClient(...)",
        message="msads ServiceClient(...) accepts timeout= / cache= but ignores them (**options), so your timeout is silently dropped.",
        fix="Remove timeout= and cache= from ServiceClient(...); pass _request_timeout=<seconds> on each service call instead.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-KWARGS-CALL",
        default_severity="fix",
        language="python",
        short_description="SOAP-style service call with field keyword arguments",
        message="msads service methods take one request object (e.g. get_campaigns_by_account_id_request=...), not SOAP-style field keywords like AccountId=.",
        fix="Build the request model (e.g. GetCampaignsByAccountIdRequest(AccountId=...)) and pass it as the single argument.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-V13-STAR",
        default_severity="review",
        language="python",
        short_description="Wildcard import from bingads.v13",
        message="'from bingads.v13 import ...' should be checked for SOAP model imports.",
        fix="Replace with 'from openapi_client.models.<service> import *' (bingads.v13.bulk and .reporting stay).",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-ENUM-FACTORY",
        default_severity="review",
        language="python",
        short_description="Enum attribute access via factory.create('<Name>').<Member>",
        message="Enum factory attribute access changes in msads REST models.",
        fix="Use uppercase enum member (e.g. BudgetLimitType.DAILYBUDGETSTANDARD) or string value; combine flags with |.",
        doc=DOC_PYTHON,
    ),
    RuleMeta(
        rule_id="PY-KVP",
        default_severity="fix",
        language="python",
        short_description="SOAP KeyValuePairOfstringstring model name",
        message="KeyValuePairOfstringstring was renamed to KeyValuePairOfstringAndstring in msads.",
        fix="Replace KeyValuePairOfstringstring with KeyValuePairOfstringAndstring(Key=..., Value=...).",
        doc=DOC_PYTHON,
    ),
    # PHP code rules
    RuleMeta(
        rule_id="PHP-NS",
        default_severity="fix",
        language="php",
        short_description="Legacy Microsoft\\BingAds\\ PHP namespace",
        message="PHP namespace Microsoft\\BingAds\\ changed to Microsoft\\MsAds\\Rest\\ in microsoft/msads.",
        fix="Update namespace to Microsoft\\MsAds\\Rest\\ (Auth\\, Model\\<Service>\\, Api\\).",
        doc=DOC_PHP,
    ),
    RuleMeta(
        rule_id="PHP-SOAPVAR",
        default_severity="fix",
        language="php",
        short_description="PHP SoapVar polymorphism wrapper",
        message="new SoapVar(...) is removed in microsoft/msads because JSON handles polymorphism directly.",
        fix="Remove new SoapVar(...) wrapping and pass model objects directly.",
        doc=DOC_PHP,
    ),
    RuleMeta(
        rule_id="PHP-SOAPFAULT",
        default_severity="fix",
        language="php",
        short_description="PHP SoapFault exception handling",
        message="SoapFault is replaced by Microsoft\\MsAds\\Rest\\ApiException in microsoft/msads.",
        fix="Catch Microsoft\\MsAds\\Rest\\ApiException (use getCode(), getResponseBody()) instead of SoapFault.",
        doc=DOC_PHP,
    ),
    RuleMeta(
        rule_id="PHP-GETSERVICE",
        default_severity="fix",
        language="php",
        short_description="PHP ServiceClient->GetService() call",
        message="ServiceClient->GetService() is replaced by *ServiceApi classes with camelCase methods.",
        fix="Instantiate the *ServiceApi class directly (e.g. CampaignManagementServiceApi) and call camelCase methods.",
        doc=DOC_PHP,
    ),
    RuleMeta(
        rule_id="PHP-SCTYPE",
        default_severity="fix",
        language="php",
        short_description="PHP ServiceClientType:: enum usage",
        message="ServiceClientType:: is replaced by dedicated *ServiceApi classes in microsoft/msads.",
        fix="Replace ServiceClientType:: with the corresponding Microsoft\\MsAds\\Rest\\Api\\*ServiceApi class.",
        doc=DOC_PHP,
    ),
    RuleMeta(
        rule_id="PHP-ENV",
        default_severity="fix",
        language="php",
        short_description="Mixed-case ApiEnvironment::Production / ::Sandbox",
        message="ApiEnvironment enum constants are uppercase in microsoft/msads.",
        fix="Change ApiEnvironment::Production / ::Sandbox to ApiEnvironment::PRODUCTION / ::SANDBOX.",
        doc=DOC_PHP,
    ),
    # .NET code rules
    RuleMeta(
        rule_id="NET-WCF",
        default_severity="review",
        language="dotnet",
        short_description=".NET System.ServiceModel (WCF) reference alongside Microsoft.BingAds",
        message="Microsoft.BingAds.SDK >= 13.0.22 uses HttpClient instead of System.ServiceModel (WCF).",
        fix="Remove or migrate System.ServiceModel WCF bindings/references when upgrading Microsoft.BingAds.SDK to 13.0.22+.",
        doc=DOC_CSHARP,
    ),
    RuleMeta(
        rule_id="NET-FAULT",
        default_severity="review",
        language="dotnet",
        short_description=".NET WCF FaultException<...> handling alongside Microsoft.BingAds",
        message="Microsoft.BingAds.SDK >= 13.0.22 replaces WCF transport with HttpClient.",
        fix="Review FaultException<...> catch blocks against Microsoft.BingAds.SDK 13.0.22+ REST behavior.",
        doc=DOC_CSHARP,
    ),
    # Java code rules
    RuleMeta(
        rule_id="JAVA-BINDINGPROVIDER",
        default_severity="fix",
        language="java",
        short_description="Java JAX-WS BindingProvider cast/import with com.microsoft.bingads",
        message="ServiceClient.getService() no longer returns a JAX-WS provider-specific object in 13.0.22+.",
        fix="Remove javax.xml.ws.BindingProvider imports and casts from ServiceClient.getService().",
        doc=DOC_JAVA,
    ),
    RuleMeta(
        rule_id="JAVA-CONTEXT",
        default_severity="review",
        language="java",
        short_description="Java async Response.getContext() call with com.microsoft.bingads",
        message="Async Response.getContext() returns only TrackingId in com.microsoft.bingads 13.0.22+.",
        fix="Verify .getContext() only reads TrackingId (other JAX-WS context keys are unavailable in REST).",
        doc=DOC_JAVA,
    ),
]

RULES: Dict[str, RuleMeta] = {rule.rule_id: rule for rule in RULE_LIST}


def _make_line_rule(
    rule_id: str,
    pattern: str,
    extensions: Optional[Tuple[str, ...]],
    file_contains: Optional[Tuple[str, bool]] = None,
    flags: int = 0,
    severity: Optional[str] = None,
) -> LineRule:
    meta = RULES[rule_id]
    return LineRule(
        rule_id=rule_id,
        severity=severity or meta.default_severity,
        language=meta.language,
        extensions=extensions,
        pattern=re.compile(pattern, flags),
        file_contains=file_contains,
        message=meta.message,
        fix=meta.fix,
        doc=meta.doc,
    )


PY_EXTS: Tuple[str, ...] = (".py", ".ipynb")
PHP_EXTS: Tuple[str, ...] = (".php",)
NET_EXTS: Tuple[str, ...] = (".cs", ".vb", ".fs")
JAVA_EXTS: Tuple[str, ...] = (".java", ".kt")
# Python code rules only run in files that look like Bing Ads / suds code, so
# generic patterns (e.g. x["string"], factory.create) don't fire in unrelated code.
PY_GATE: Tuple[str, bool] = ("bingads|serviceclient|suds|campaignmanagement|authorization_data|msads", True)

LINE_RULES: List[LineRule] = [
    # Raw HTTP / SOAP rules (any non-binary text file)
    _make_line_rule(
        "RAW-SOAP-ENDPOINT",
        r"""https?://[a-z]+\.api(?:\.sandbox)?\.bingads\.microsoft\.com/Api/[^\s"'<>]*?\.svc(?:\?(?:single)?[Ww]sdl)?""",
        extensions=None,
    ),
    _make_line_rule(
        "RAW-SOAP-ACTION",
        r"\bSOAPAction\b",
        extensions=None,
        file_contains=("bingads.microsoft.com", True),
        flags=re.IGNORECASE,
    ),
    _make_line_rule(
        "RAW-AUTH-HEADER",
        r"""(?:["']AuthenticationToken["']|\bAuthenticationToken\s*[:=]|<(?:[A-Za-z0-9_]+:)?AuthenticationToken\b)""",
        extensions=None,
        file_contains=("bingads.microsoft.com", True),
    ),
    # Python code rules (note: PY-SUDS-OPTS is multi-line and handled by scanner.py)
    _make_line_rule(
        "PY-SUDS-IMPORT",
        r"(?:^\s*(?:from\s+suds(?:\.\w+)*\s+import|import\s+suds\b)|\bWebFault\b)",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-SET-NONE",
        r"\bset_elements_to_none\s*\(",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-NS-PREFIX",
        r"""factory\.create\(\s*['"]ns\d+:""",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-ARRAYOF",
        r"""factory\.create\(\s*['"]ArrayOf""",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-RESP-WRAPPER",
        r"""\.[A-Z]\w*\[['"](?:long|string|int|Campaign|AdGroup|Keyword|Ad|AdExtension|AdvertiserAccount|Budget|Label|BatchError|OperationError)['"]\]""",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-SOAP-CLIENT",
        r"\.soap_client\b",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-V13-STAR",
        r"^\s*from\s+bingads\.v13\s+import\b",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-ENUM-FACTORY",
        r"""factory\.create\(\s*['"](?!ArrayOf)[A-Za-z0-9_:]+['"]\s*\)\.[A-Za-z_][A-Za-z0-9_]*""",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    _make_line_rule(
        "PY-KVP",
        r"\bKeyValuePairOfstringstring\b",
        extensions=PY_EXTS,
        file_contains=PY_GATE,
    ),
    # PHP code rules
    _make_line_rule(
        "PHP-NS",
        r"Microsoft\\BingAds\\",
        extensions=PHP_EXTS,
    ),
    _make_line_rule(
        "PHP-SOAPVAR",
        r"\bnew\s+SoapVar\s*\(",
        extensions=PHP_EXTS,
    ),
    _make_line_rule(
        "PHP-SOAPFAULT",
        r"\bSoapFault\b",
        extensions=PHP_EXTS,
    ),
    _make_line_rule(
        "PHP-GETSERVICE",
        r"->GetService\s*\(",
        extensions=PHP_EXTS,
    ),
    _make_line_rule(
        "PHP-SCTYPE",
        r"\bServiceClientType::",
        extensions=PHP_EXTS,
    ),
    _make_line_rule(
        "PHP-ENV",
        r"\bApiEnvironment::(?:Production|Sandbox)\b",
        extensions=PHP_EXTS,
    ),
    # .NET code rules
    _make_line_rule(
        "NET-WCF",
        r"\bSystem\.ServiceModel\b",
        extensions=NET_EXTS,
        file_contains=("Microsoft.BingAds", False),
    ),
    _make_line_rule(
        "NET-FAULT",
        r"\bFaultException\s*<",
        extensions=NET_EXTS,
        file_contains=("Microsoft.BingAds", False),
    ),
    # Java code rules
    _make_line_rule(
        "JAVA-BINDINGPROVIDER",
        r"\bBindingProvider\b",
        extensions=JAVA_EXTS,
        file_contains=("com.microsoft.bingads", False),
    ),
    _make_line_rule(
        "JAVA-CONTEXT",
        r"\.getContext\s*\(",
        extensions=JAVA_EXTS,
        file_contains=("com.microsoft.bingads", False),
    ),
]


# --- lite edition: dependency checks and raw SOAP endpoints only ---
_LITE_IDS = {'DEP-JAVA-SDK', 'DEP-NET-SDK', 'DEP-PHP-BINGADS', 'DEP-PHP-MSADS', 'DEP-PY-BINGADS', 'DEP-PY-MSADS', 'DEP-PY-SUDS', 'RAW-SOAP-ENDPOINT'}
RULE_LIST = [r for r in RULE_LIST if r.rule_id in _LITE_IDS]
RULES = {r.rule_id: r for r in RULE_LIST}
LINE_RULES = [r for r in LINE_RULES if r.rule_id in _LITE_IDS]
