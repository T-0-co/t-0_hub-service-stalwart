"""Compare every management name the admin tools use with the schema a Stalwart release ships.

Stalwart bundles its management schema as resources/schema/schema.json.gz in the source tree of
each release (and serves it at GET /api/schema). Run this before a server upgrade:

    uv run python scripts/check_schema.py path/to/schema.json.gz              # check a release
    uv run python scripts/check_schema.py OLD.json.gz NEW.json.gz --write     # also refresh the test fixture

Without arguments it checks the committed extract tests/data/schema_names.json, which holds only
names (no descriptions) of the types used here. Exit code 1 means that a name is missing.

@claude When an admin tool starts to use another field, add it to USAGE. The scan over
        admin_ops.py reports field names that are used but not listed.
"""

from __future__ import annotations

import ast
import gzip
import json
import sys
from pathlib import Path
from typing import Any

from stalwart_mcp.admin_ops import SIMPLE_ACTIONS
from stalwart_mcp.compat import RENAMED

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "data" / "schema_names.json"
SOURCE = ROOT / "src" / "stalwart_mcp" / "admin_ops.py"

# Schema type -> fields the tools send or read, in 1.x spelling (0.16 names come from compat.RENAMED).
USAGE: dict[str, set[str]] = {
    "UserAccount": {
        *("name", "domainId", "description", "aliases", "quotas", "credentials", "memberGroupIds", "roles", "permissions"),
        *("emailAddress", "usedDiskQuota", "createdAt", "locale"),
    },
    "GroupAccount": {"name", "domainId", "description", "aliases", "quotas", "emailAddress", "usedDiskQuota", "createdAt"},
    "EmailAlias": {"name", "domainId", "enable"},
    "PasswordCredential": {"secret", "expiresAt", "allowedIps", "otpUrl"},
    "SecondaryCredential": {"description", "expiresAt", "allowedIps", "createdAt"},
    "PermissionsList": {"enabledPermissions", "disabledPermissions"},
    "Domain": {
        *("name", "aliases", "enable", "description", "dkimManagement", "dnsManagement", "certificateManagement"),
        *("catchAllAddress", "createdAt", "dnsZoneFile"),
    },
    "Dkim1Signature": {"domainId", "selector", "stage", "createdAt", "nextTransitionAt"},
    "Dkim2Signature": {"domainId", "selector", "stage", "createdAt", "nextTransitionAt"},
    "MailingList": {"name", "domainId", "description", "aliases", "recipients", "emailAddress"},
    "QueuedMessage": {"returnPath", "size", "createdAt", "nextRetry", "flags", "recipients"},
    "QueuedRecipient": {"status", "retryCount", "retryDue", "queueName"},
    "ServerResponse": {"responseCode", "responseEnhanced", "responseHostname", "responseMessage"},
    "DeliveryError": {"errorType", "errorMessage", "responseCode", "responseEnhanced", "responseHostname", "responseMessage"},
    "BlockedIp": {"address", "reason", "createdAt", "expiresAt"},
    "AllowedIp": {"address", "reason", "createdAt", "expiresAt"},
    "DmarcExternalReport": {"report", "receivedAt"},
    "TlsExternalReport": {"report", "receivedAt"},
    "DmarcReport": {"orgName", "policyDomain", "policyDisposition", "dateRangeStart", "dateRangeEnd", "records"},
    "DmarcReportRecord": {"sourceIp", "count", "headerFrom", "evaluatedSpf", "evaluatedDkim", "evaluatedDisposition"},
    "TlsReport": {"organizationName", "dateRangeStart", "dateRangeEnd", "policies"},
    "TlsReportPolicy": {"policyDomain", "policyType", "totalSuccessfulSessions", "totalFailedSessions", "failureDetails"},
    "TlsFailureDetails": {"resultType"},
    "Log": {"timestamp", "level", "event", "details"},
    "TaskStatusRetry": {"attemptNumber", "failureReason"},
    "TaskStatusFailed": {"failedAttemptNumber", "failureReason"},
    "TaskSpamFilterMaintenance": {"maintenanceType", "status", "due"},
    "TaskDomainManagement": {"domainId", "status", "due"},
    "TaskDnsManagement": {"domainId", "updateRecords", "onSuccessRenewCertificate", "status", "due"},
    "TaskAccountMaintenance": {"accountId", "maintenanceType", "status", "due"},
    "DmarcTroubleshoot": {"remoteIp", "ehloDomain", "mailFrom", "spfEhloDomain", "spfMailFromDomain", "message"},
    "SpamClassify": {"message", "remoteIp", "ehloDomain", "mailFrom", "rcptTo"},
}
# Object type -> values of @type the tools send, filter by or compare with.
VARIANTS: dict[str, set[str]] = {
    "Account": {"User", "Group"},
    "UserRoles": {"User", "Admin"},
    "Permissions": {"Inherit", "Merge"},
    "Credential": {"Password", "AppPassword", "ApiKey"},
    "DkimManagement": {"Automatic", "Manual"},
    "Task": {"SpamFilterMaintenance", "DkimManagement", "DnsManagement", "AcmeRenewal", "AccountMaintenance"},
    "TaskStatus": {"Retry", "Failed"},
    "Action": {*SIMPLE_ACTIONS, "TroubleshootDmarc", "ClassifySpam"},
}
ENUMS: dict[str, set[str]] = {
    "TaskSpamFilterMaintenanceType": {"train", "retrain"},
    "TaskAccountMaintenanceType": {"recalculateQuota", "reindex", "purge"},
    "StorageQuota": {"maxDiskQuota"},
    "BlockReason": {"manual"},
    "DmarcResult": {"pass"},
    "Permission": {"authenticate", "sysAccountCreate", "sysAccountQuery"},
}
# View -> filter conditions the tools send. External reports are not here: the schema does not list their `text`
# condition, although the server accepts it (jmap/src/registry/mapping/report.rs).
FILTERS: dict[str, set[str]] = {
    "Account/User": {"text", "name", "domainId"},
    "Account/Group": {"text", "name", "domainId"},
    "Domain": {"text"},
    "MailingList": {"text"},
    "QueuedMessage": {"to", "returnPath", "text", "due"},
    "BlockedIp": {"address"},
    "AllowedIp": {"address"},
    "Log": {"text"},
    "Task": {"status", "@type"},
}
# Names that exist only on one side, on purpose.
ONLY_V1 = {"variants": {"TaskStatus": {"Stalled"}}, "fields": {"ReloadSettingsResult": {"warnings"}, "Sharing": {"allowDirectoryQueries"}}}
# Extra types kept in the fixture for the generic tools' tests.
EXTRA_TYPES = {"MtaRouteRelay", "MtaRouteCommon", "Sharing"}
# Python-side or JMAP-side names (keys of tool results, filters) that merely look like fields.
NOT_FIELDS = {"description", "properties", "type", "expires", "from", "to", "host"}


def load(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    return json.loads(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)


def is_v1(schema: dict[str, Any]) -> bool:
    return "enable" in schema["fields"]["Domain"]


def extract(raw: dict[str, Any]) -> dict[str, Any]:
    """The names of the types used here, from a full schema."""
    types = set(USAGE) | EXTRA_TYPES | set(ONLY_V1["fields"])
    fields = {t: sorted(raw["fields"][f"x:{t}"]["properties"]) for t in sorted(types) if f"x:{t}" in raw["fields"]}
    objects = {name[2:]: s for name, s in raw["schemas"].items() if name.startswith("x:")}
    variants = {}
    for name in sorted({*VARIANTS, "DkimSignature", "MtaRoute", *(t for t in fields if t in objects)}):
        schema = objects[name]
        if schema["type"] == "single":
            variants[name] = {"": schema["schemaName"][2:]}
        else:
            variants[name] = {v["name"]: (v.get("schemaName") or "x:")[2:] or None for v in schema["variants"]}
    enums = {name: sorted(e["name"] for e in raw["enums"][name]) for name in ENUMS if name != "Permission"}
    enums["Permission"] = sorted(ENUMS["Permission"] & {e["name"] for e in raw["enums"]["Permission"]})
    singletons = sorted(n[2:] for n, o in raw["objects"].items() if o["type"] == "singleton")
    filters = {v: sorted(f["field"] for f in raw["lists"].get(f"x:{v}", {}).get("filters") or []) for v in FILTERS}
    return {"fields": fields, "variants": variants, "enums": enums, "filters": filters, "singletons": singletons}


def problems(schema: dict[str, Any]) -> list[str]:
    """Everything the tools use that this schema (from `extract`) does not know."""
    v1 = is_v1(schema)
    out = []

    def missing(kind: str, table: dict[str, set[str]], known: dict[str, Any]) -> None:
        for type_, names in table.items():
            if type_ not in known:
                out.append(f"{kind}: {type_} does not exist")
                continue
            for name in sorted(names):
                sent = name if v1 or kind != "field" else RENAMED.get(type_, {}).get(name, name)
                if sent not in known[type_]:
                    out.append(f"{kind}: {type_}.{sent} does not exist")

    missing("field", USAGE, schema["fields"])
    missing("variant", VARIANTS, schema["variants"])
    missing("enum", ENUMS, schema["enums"])
    missing("filter", FILTERS, schema["filters"])
    if v1:
        missing("field", ONLY_V1["fields"], schema["fields"])
        missing("variant", ONLY_V1["variants"], schema["variants"])
    return out


def unlisted(raw_or_extract: dict[str, Any]) -> list[str]:
    """camelCase strings in admin_ops.py that are fields of a listed type but missing in USAGE."""
    known = {name for names in raw_or_extract["fields"].values() for name in names}
    listed = {n for names in USAGE.values() for n in names} | {old for names in RENAMED.values() for old in names.values()}
    listed |= {n for names in ONLY_V1["fields"].values() for n in names} | NOT_FIELDS
    used = {n.value for n in ast.walk(ast.parse(SOURCE.read_text())) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    used = {part for value in used for part in value.split("/")}
    return sorted((used & known) - listed)


def main(argv: list[str]) -> int:
    write = "--write" in argv
    paths = [Path(a) for a in argv if not a.startswith("--")]
    schemas = {str(p): extract(load(p)) for p in paths} or json.loads(FIXTURE.read_text())
    failed = False
    for name, schema in schemas.items():
        found = problems(schema) + [f"not listed in USAGE: {n}" for n in unlisted(schema)]
        failed |= bool(found)
        print(f"{name} ({'1.x' if is_v1(schema) else '0.16'}): " + ("ok" if not found else f"{len(found)} problem(s)"))
        for line in found:
            print(f"  {line}")
    if write:
        keyed = {("1.x" if is_v1(s) else "0.16"): s for s in schemas.values()}
        FIXTURE.write_text(json.dumps(keyed, indent=1, sort_keys=True) + "\n")
        print(f"wrote {FIXTURE.relative_to(ROOT)}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
