"""Metadata-only sanitization templates. No customer values or file I/O."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import json

from .errors import SanitizationError


class FieldType(StrEnum):
    GUID = "GUID"
    EMAIL = "EMAIL"
    IP = "IP"
    MAC = "MAC"
    DOMAIN = "DOMAIN"
    HOSTNAME = "HOSTNAME"
    NAME = "NAME"
    MESSAGE_ID = "MESSAGE_ID"
    IDENTIFIER = "IDENTIFIER"
    URL = "URL"
    PHONE = "PHONE"
    SECRET = "SECRET"
    VERSION = "VERSION"
    PRESERVE = "PRESERVE"
    OTHER = "OTHER"
    NET_ID = "NET_ID"
    LEGACY_DN = "LEGACY_DN"
    EMAIL_LIST = "EMAIL_LIST"
    JSON_DATA = "JSON_DATA"
    METADATA = "METADATA"


DETECTOR_TYPES = (
    FieldType.GUID, FieldType.EMAIL, FieldType.IP, FieldType.MAC, FieldType.DOMAIN,
)


@dataclass(frozen=True)
class FieldRule:
    name: str
    type: FieldType

    def __post_init__(self) -> None:
        if (
            not isinstance(self.name, str)
            or not self.name.strip()
            or self.name != self.name.strip()
            or len(self.name) > 128
            or ":" in self.name
            or not self.name.isprintable()
            or not isinstance(self.type, FieldType)
        ):
            raise SanitizationError("Invalid template field name or type.")


@dataclass(frozen=True)
class Template:
    name: str
    fields: tuple[FieldRule, ...] = ()
    detect: tuple[FieldType, ...] = DETECTOR_TYPES
    term_type: FieldType = FieldType.OTHER

    def __post_init__(self) -> None:
        if (
            not isinstance(self.name, str)
            or not self.name.strip()
            or self.name != self.name.strip()
            or len(self.name) > 80
            or not self.name.isprintable()
            or not isinstance(self.fields, tuple)
            or len(self.fields) > 512
            or any(not isinstance(rule, FieldRule) for rule in self.fields)
            or not isinstance(self.detect, tuple)
            or any(not isinstance(kind, FieldType) or kind not in DETECTOR_TYPES for kind in self.detect)
            or len(set(self.detect)) != len(self.detect)
            or not isinstance(self.term_type, FieldType)
        ):
            raise SanitizationError("Invalid template definition.")
        if len({rule.name.casefold() for rule in self.fields}) != len(self.fields):
            raise SanitizationError("Template field names must be unique ignoring case.")

    def to_json(self) -> str:
        return json.dumps(
            {
                "schema_version": 1,
                "name": self.name,
                "detect": list(self.detect),
                "term_type": self.term_type,
                "fields": [{"name": rule.name, "type": rule.type} for rule in self.fields],
            },
            indent=2,
            ensure_ascii=True,
        ) + "\n"

    @classmethod
    def from_json(cls, content: str) -> Template:
        def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
            result: dict[str, object] = {}
            for name, value in items:
                if name in result:
                    raise SanitizationError("Duplicate template JSON keys are not supported.")
                result[name] = value
            return result

        try:
            data = json.loads(content, object_pairs_hook=pairs)
            if (
                not isinstance(data, dict)
                or set(data) != {"schema_version", "name", "detect", "term_type", "fields"}
                or type(data["schema_version"]) is not int
                or data["schema_version"] != 1
                or not isinstance(data["fields"], list)
                or not isinstance(data["detect"], list)
                or any(
                    not isinstance(rule, dict) or set(rule) != {"name", "type"}
                    for rule in data["fields"]
                )
            ):
                raise SanitizationError("Unsupported template schema.")
            return cls(
                name=data["name"],
                fields=tuple(FieldRule(rule["name"], FieldType(rule["type"])) for rule in data["fields"]),
                detect=tuple(FieldType(kind) for kind in data["detect"]),
                term_type=FieldType(data["term_type"]),
            )
        except SanitizationError:
            raise
        except (ValueError, TypeError, RecursionError):
            raise SanitizationError("Template JSON could not be processed safely.") from None


def _rules(kind: FieldType, names: str) -> tuple[FieldRule, ...]:
    return tuple(FieldRule(name, kind) for name in names.split())


GENERAL = Template(
    "General",
    _rules(FieldType.NAME, "Name DisplayName GivenName Surname FirstName LastName Alias SamAccountName Identity")
    + _rules(FieldType.OTHER, "Subject")
    + _rules(FieldType.EMAIL, "Email EmailAddress")
    + _rules(FieldType.IP, "IPAddress SourceIP DestinationIP")
    + _rules(FieldType.MAC, "MACAddress PhysicalAddress")
    + _rules(FieldType.HOSTNAME, "HostName")
    + _rules(FieldType.MESSAGE_ID, "MessageId InternetMessageId")
    + _rules(FieldType.URL, "URL")
    + _rules(FieldType.PHONE, "PhoneNumber TelephoneNumber"),
)

EXCHANGE_ONLINE = Template(
    "ExchangeOnline",
    GENERAL.fields
    + _rules(
        FieldType.GUID,
        "ExchangeGuid DatabaseGuid ArchiveGuid ArchiveDatabaseGuid DisabledArchiveGuid "
        "ExternalDirectoryObjectId Guid ExchangeObjectId MessageTraceId NetworkMessageId "
        "Network_message_id TenantId MailboxGuid tenant_id",
    )
    + _rules(
        FieldType.EMAIL,
        "PrimarySmtpAddress UserPrincipalName WindowsEmailAddress WindowsLiveID "
        "MicrosoftOnlineServicesID SenderAddress RecipientAddress Sender Recipient "
        "ForwardingSmtpAddress JournalArchiveAddress EmailAddresses ProxyAddresses",
    )
    + _rules(FieldType.MESSAGE_ID, "Message_id Message-ID OriginalMessageId")
    + _rules(FieldType.IP, "FromIP ToIP ClientIP OriginalClientIP OriginalServerIP")
    + _rules(FieldType.IP, "client_ip server_ip original_client_ip original_server_ip")
    + _rules(FieldType.HOSTNAME, "ServerName OriginatingServer MailboxMoveRemoteHostName")
    + _rules(FieldType.HOSTNAME, "client_hostname server_hostname")
    + _rules(FieldType.EMAIL, "sender_address return_path")
    + _rules(FieldType.EMAIL_LIST, "recipient_address related_recipient_address")
    + _rules(FieldType.OTHER, "message_subject")
    + _rules(FieldType.IDENTIFIER, "connector_id")
    + _rules(
        FieldType.METADATA,
        "source_context recipient_status reference message_info custom_data Details",
    )
    + _rules(FieldType.NET_ID, "NetID")
    + _rules(FieldType.LEGACY_DN, "LegacyExchangeDN ServerLegacyDN")
    + _rules(FieldType.VERSION, "ExchangeVersion AdminDisplayVersion")
    + _rules(FieldType.IDENTIFIER, "InternalMessageId Internal_message_id ImmutableId SourceAnchor")
    + _rules(
        FieldType.NAME,
        "Id SimpleDisplayName ForwardingAddress LinkedMasterAccount LitigationHoldOwner Manager "
        "ModeratedBy GrantSendOnBehalfTo RejectMessagesFrom RejectMessagesFromDLMembers "
        "RejectMessagesFromSendersOrMembers AcceptMessagesOnlyFrom AcceptMessagesOnlyFromDLMembers "
        "AcceptMessagesOnlyFromSendersOrMembers ArbitrationMailbox DefaultPublicFolderMailbox "
        "EffectivePublicFolderMailbox Office Department Company "
        "AcceptMessagesOnlyFromWithDisplayNames AcceptMessagesOnlyFromSendersOrMembersWithDisplayNames "
        "AcceptMessagesOnlyFromDLMembersWithDisplayNames GrantSendOnBehalfToWithDisplayNames "
        "ForwardingAddressWithDisplayNames",
    )
    + _rules(FieldType.OTHER, "MailTip RetentionComment"),
)

def _preset(name: str, *groups: tuple[FieldRule, ...]) -> Template:
    rules = {rule.name.casefold(): rule for rule in GENERAL.fields}
    for group in groups:
        rules.update((rule.name.casefold(), rule) for rule in group)
    return Template(name, tuple(rules.values()))


def _named(kind: FieldType, *names: str) -> tuple[FieldRule, ...]:
    return tuple(FieldRule(name, kind) for name in names)


_AUDIT_TECHNICAL = _rules(
    FieldType.PRESERVE,
    "Operation Operations RecordType Workload ResultStatus UserType LogonType InternalLogonType "
    "Version CreationTime StartTime EndTime AuthType TokenType ExternalAccess CrossMailboxOperation "
    "OperationCount RecipientCount RecipientsCount Size SizeInBytes FileSize Severity RuleMode "
    "IsRecord IsViewableByExternalUsers SaveToSentItems",
)
MICROSOFT365_AUDIT = _preset(
    "Microsoft365Audit",
    _rules(FieldType.JSON_DATA, "AuditData"),
    _rules(FieldType.IDENTIFIER, "RecordId UserKey ObjectId SessionId CorrelationId"),
    _rules(FieldType.NAME, "UserId UserIds AssociatedAdminUnitsNames"),
    _rules(FieldType.OTHER, "AssociatedAdminUnits"),
    _AUDIT_TECHNICAL,
)
MAIL_SECURITY = _preset(
    "MailSecurity",
    _named(
        FieldType.EMAIL_LIST, "Recipients", "To", "Cc", "Sender", "Recipient",
        "Sender address", "Sender mail from address",
    ),
    _named(FieldType.NAME, "Sender display name", "Sender tags", "Recipient tags"),
    _named(FieldType.DOMAIN, "Sender domain", "Sender mail from domain"),
    _named(FieldType.IP, "Sender IP"),
    _named(FieldType.MESSAGE_ID, "Message ID", "Internet message ID"),
    _named(FieldType.GUID, "Network message ID", "Sender Object Id", "Recipient Object Id"),
    _named(
        FieldType.IDENTIFIER, "Alert ID", "File hash", "Exchange transport rule", "Connector",
        "Data loss prevention rule",
    ),
    _named(
        FieldType.METADATA, "Context", "URLs", "Details", "Additional actions", "Threats",
        "File threats", "Final system override", "Tenant system override(s)", "User system override(s)",
    ),
)
MAILBOX_REPORTS = _preset(
    "MailboxReports",
    _named(FieldType.NAME, "User Principal Name", "Email address"),
    _named(FieldType.NAME, "Display Name", "User name"),
    _named(FieldType.OTHER, "Added via"),
)
IDENTITY_AUDIT = _preset(
    "IdentityAudit",
    _rules(
        FieldType.IDENTIFIER,
        "CorrelationId ActorObjectId ActorHomeTenantId ActorServicePrincipalId "
        "Target1ObjectId Target2ObjectId Target3ObjectId",
    ),
    _rules(
        FieldType.NAME,
        "ActorDisplayName ActorHomeTenantName ActorServicePrincipalName "
        "Target1DisplayName Target2DisplayName Target3DisplayName",
    ),
    _rules(
        FieldType.EMAIL,
        "ActorUserPrincipalName Target1UserPrincipalName Target2UserPrincipalName Target3UserPrincipalName",
    ),
    _named(FieldType.METADATA, "ResultReason", "User Agent"),
    tuple(
        FieldRule(f"Target{target}ModifiedProperty{prop}{suffix}", FieldType.METADATA)
        for target in range(1, 4) for prop in range(1, 6) for suffix in ("OldValue", "NewValue")
    ),
    tuple(FieldRule(f"AdditionalDetail{i}Value", FieldType.METADATA) for i in range(1, 7)),
)
CALENDAR_DIAGNOSTICS = _preset(
    "CalendarDiagnostics",
    _rules(
        FieldType.IDENTIFIER,
        "CalendarLogRequestId CleanGlobalObjectId GlobalObjectId ExternalSharingMasterId",
    ),
    _rules(
        FieldType.NAME,
        "ParentDisplayName OriginalParentDisplayName Location ResponsibleUserName ReceivedBy "
        "ReceivedRepresenting From",
    ),
    _rules(FieldType.EMAIL_LIST, "Sender"),
    _rules(
        FieldType.METADATA,
        "DisplayAttendeesAll ShortClientInfoString LogClientInfoString RecurrencePattern",
    ),
    _rules(FieldType.OTHER, "SubjectProperty AppointmentRecurrenceBlob"),
)
RESOURCE_DIAGNOSTICS = _preset(
    "ResourceDiagnostics",
    _rules(FieldType.IDENTIFIER, "environmentId resourceId userId"),
    _rules(FieldType.JSON_DATA, "attributes context"),
    _rules(FieldType.METADATA, "userAgent"),
)
SUPPORT_CASES = _preset(
    "SupportCases",
    _named(FieldType.IDENTIFIER, "Case number"),
    _named(FieldType.OTHER, "Customer title", "Internal title", "Priority Reason"),
)
POWERSHELL_FORMATTING = _preset(
    "PowerShellFormatting",
    _rules(
        FieldType.OTHER,
        "pageHeaderEntry pageFooterEntry autosizeInfo shapeInfo groupingEntry",
    ),
)
DNS_DIAGNOSTICS = _preset("DNSDiagnostics", _named(FieldType.METADATA, "MX records"))
APPLICATION_USAGE = _preset("ApplicationUsage", _rules(FieldType.GUID, "TenantID AppID"))
DIRECTORY_EXPORT = _preset("DirectoryExport", _rules(FieldType.GUID, "GUID"))

BUILTIN_TEMPLATES = {
    template.name: template for template in (
        EXCHANGE_ONLINE, GENERAL, MICROSOFT365_AUDIT, MAIL_SECURITY, MAILBOX_REPORTS,
        IDENTITY_AUDIT, CALENDAR_DIAGNOSTICS, RESOURCE_DIAGNOSTICS, SUPPORT_CASES,
        POWERSHELL_FORMATTING, DNS_DIAGNOSTICS, APPLICATION_USAGE, DIRECTORY_EXPORT,
    )
}
