"""Zentrale Eingabevalidierung gegen Command-/Config-/Path-Injection."""
import ipaddress
import json
import re

# Erlaubte Zeichensätze (kein Whitespace, keine Shell-Metazeichen)
RE_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,63}$")           # Objektnamen
RE_PATH = re.compile(r"^(?!.*\.\.)[a-zA-Z0-9/_\.\-~]{1,200}$")        # Pfade, kein ..
RE_HOST = re.compile(r"^[a-zA-Z0-9\.\-]{1,253}$")                     # Hostname
RE_DOMAIN = re.compile(r"^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$")
RE_IFACE = re.compile(r"^[a-zA-Z0-9\.\-:]{1,32}$")                    # Netzwerk-Interface


def require(pattern, value, field):
    value = (value or "").strip()
    if not pattern.match(value):
        raise ValueError(f"Ungültiger Wert für {field}: {value!r}")
    return value


def clean_name(v, f="Name"):      return require(RE_NAME, v, f)
def clean_path(v, f="Pfad"):      return require(RE_PATH, v, f)
def clean_host(v, f="Host"):
    value = (v or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    if RE_HOST.fullmatch(value):
        return value
    raise ValueError(f"Ungültiger Wert für {f}: {value!r}")


def clean_bind_ip(v, f="Bind-IP"):
    value = (v or "").strip()
    if value == "*":
        return value
    return clean_host(value, f)


MAX_BIND_IPS = 16


def clean_bind_ips(values, f="Bind-Adressen"):
    """Liste von Bind-Adressen: dedupliziert, begrenzt, einzeln validiert."""
    if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
        raise ValueError(f"{f}: Liste von Adressen erwartet")
    cleaned, seen = [], set()
    for value in values:
        address = clean_bind_ip(value, f)
        if address not in seen:
            seen.add(address)
            cleaned.append(address)
    if not cleaned:
        raise ValueError(f"{f}: mindestens eine Adresse erforderlich")
    if len(cleaned) > MAX_BIND_IPS:
        raise ValueError(f"{f}: maximal {MAX_BIND_IPS} Adressen möglich")
    # '*'/ '::' überlappen jede konkrete Adresse der jeweiligen Familie:
    # HAProxy würde doppelte Binds auf denselben Port ablehnen.
    if "*" in cleaned and any(bind_family_of(address) == 4 for address in cleaned):
        raise ValueError(
            f"{f}: '*' bindet bereits alle IPv4-Adressen – nicht mit"
            " konkreten IPv4-Adressen kombinieren"
        )
    if "::" in cleaned and any(bind_family_of(address) == 6 for address in cleaned):
        raise ValueError(
            f"{f}: '::' bindet bereits alle IPv6-Adressen – nicht mit"
            " konkreten IPv6-Adressen kombinieren"
        )
    return cleaned


def bind_family_of(address):
    """IP-Familie einer konkreten Adresse; Wildcards und Hostnamen ohne Aussage."""
    if address in ("*", "::"):
        return None
    try:
        return ipaddress.ip_address(address).version
    except ValueError:
        return None


def bind_mirror(values):
    """Leitet die Legacy-Spalten bind_ip/bind_family aus der Adressliste ab."""
    values = values or ["*"]
    if "*" in values and "::" in values:
        return "*", "dual"
    if values[0] == "::":
        return "*", "ipv6"
    return values[0], ("ipv6" if bind_family_of(values[0]) == 6 else "ipv4")


def resolve_bind_list(row):
    """Kanonische Bind-Adressen eines Frontends: bind_ips (JSON) vor
    Legacy-Feldern bind_ip/bind_family."""
    raw = row.get("bind_ips")
    if raw:
        values = json.loads(raw) if isinstance(raw, str) else list(raw)
        if values:
            return clean_bind_ips(values)
    bind_ip = clean_bind_ip(row.get("bind_ip"), "bind_ip")
    family = row.get("bind_family") or "ipv4"
    if family not in ("ipv4", "ipv6", "dual"):
        raise ValueError("Ungültige Bind-Familie")
    if family == "dual":
        if bind_ip not in ("*", "::"):
            raise ValueError("Dual-Stack-Binds benötigen die Wildcard-Adresse '*'")
        return ["*", "::"]
    if family == "ipv6" and bind_ip == "*":
        return ["::"]
    return [bind_ip]


def require_tls_hostname(host, f="Server"):
    """HAProxy prüft Zertifikatsnamen nur gegen DNS-Namen, nicht gegen IP-Adressen."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError(
        f"{f}: Zertifikatsprüfung benötigt einen Hostnamen statt der IP-Adresse {host}"
    )


def clean_dns_resolvers(values: list[str]) -> list[str]:
    if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
        raise ValueError("DNS-Server müssen als Liste von IP-Adressen angegeben werden")
    cleaned = []
    for value in values:
        resolver = value.strip()
        host, port = resolver, "53"
        try:
            if resolver.startswith("["):
                host, closing, suffix = resolver[1:].partition("]")
                if not closing or ":" not in host:
                    raise ValueError
                if suffix:
                    if not suffix.startswith(":"):
                        raise ValueError
                    port = suffix[1:]
            elif resolver.count(":") == 1:
                host, port = resolver.split(":")
            if "%" in host or not port.isascii() or not port.isdecimal():
                raise ValueError
            address = ipaddress.ip_address(host)
            port_number = int(port)
            if not 1 <= port_number <= 65535:
                raise ValueError
        except ValueError:
            raise ValueError(
                f"Ungültiger DNS-Server: {value!r}. Erwartet wird eine IPv4-/IPv6-Adresse"
                " mit optionalem Port (1-65535)."
            ) from None
        host = f"[{address}]" if address.version == 6 else str(address)
        resolver = f"{host}:{port_number}"
        if resolver not in cleaned:
            cleaned.append(resolver)
    return cleaned


def clean_domain(v, f="Domain"):  return require(RE_DOMAIN, v, f)
def clean_iface(v, f="Interface"): return require(RE_IFACE, v, f)


def clean_vip(v, f="VIP"):
    value = (v or "").strip()
    if not value:
        return ""
    entries = [item.strip() for item in re.split(r"[\n,]+", value)]
    cleaned = []
    try:
        for item in entries:
            if not item or "%" in item:
                raise ValueError
            ipaddress.ip_interface(item)
            if item not in cleaned:
                cleaned.append(item)
    except ValueError:
        raise ValueError(f"Ungültiger Wert für {f}: {value!r}") from None
    return "\n".join(cleaned)


def no_newline(value, field="Wert"):
    value = value or ""
    if "\n" in value or "\r" in value:
        raise ValueError(f"{field} darf keinen Zeilenumbruch enthalten")
    return value


# HAProxy balance-Algorithmen mit exakt erlaubten Parametern
_BALANCE_PATTERNS = tuple(
    re.compile(p)
    for p in (
        r"roundrobin", r"static-rr", r"leastconn", r"first", r"source",
        r"uri( depth [1-9][0-9]{0,4})?( whole)?( len [1-9][0-9]{0,4})?( path-only)?",
        r"url_param [A-Za-z0-9_.\-]{1,64}( check_post)?",
        r"hdr\([A-Za-z0-9_\-]{1,64}\)( use_domain_only)?",
        r"rdp-cookie(\([A-Za-z0-9_.\-]{1,64}\))?",
        r"random(\([1-9][0-9]{0,3}\))?",
    )
)


def clean_balance(value, f="Balance"):
    value = (value or "roundrobin").strip() or "roundrobin"
    if not any(pattern.fullmatch(value) for pattern in _BALANCE_PATTERNS):
        raise ValueError(f"Ungültiger Wert für {f}: {value!r}")
    return no_newline(value, f)


# Keywords, die eine neue HAProxy-Konfigurationssektion beginnen (RCE-/Umgehungsschutz)
CONFIG_SECTION_KEYWORDS = (
    "global", "defaults", "frontend", "backend", "listen", "program",
    "userlist", "cache", "mailers", "ring", "http-errors", "log-forward",
    "resolvers", "agents", "fcgi-app", "crt-store", "tls-engine", "lua",
)
# Direktiven mit Code-Ausführung oder Authentifizierungs-Bypass
DANGEROUS_CONFIG_DIRECTIVES = (
    "lua-load", "lua-load-per-thread", "module-load", "stats socket",
)


def _matches_directive(tokens, directive):
    """Token-weiser Vergleich – robust gegen beliebigen Whitespace zwischen Tokens."""
    parts = directive.split()
    return tokens[: len(parts)] == parts


def clean_config_block(value, field="Wert"):
    """Mehrzeiliger freier Config-Block: keine Sektions-Keywords, keine Code-Ausführung."""
    for raw_line in (value or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.lower().split()
        first = tokens[0]
        if first in CONFIG_SECTION_KEYWORDS or first.split("(", 1)[0] in CONFIG_SECTION_KEYWORDS:
            raise ValueError(
                f"{field}: Sektions-Keyword '{first}' ist in freien Config-Blöcken nicht erlaubt"
            )
        if any(_matches_directive(tokens, d) for d in DANGEROUS_CONFIG_DIRECTIVES):
            raise ValueError(
                f"{field}: '{first}' ist in freien Config-Blöcken nicht erlaubt"
            )
    return value or ""


def clean_webhook_url(value, f="Webhook-URL"):
    """Nur http/https-URLs ohne Zugangsdaten zulassen (SSRF-/file://-Schutz)."""
    from urllib.parse import urlsplit

    url = (value or "").strip()
    if not url:
        return ""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"{f}: nur http/https mit Host erlaubt")
    if "@" in parts.netloc:
        raise ValueError(f"{f}: keine Zugangsdaten in der URL erlaubt")
    return url
