"""Fact-only parsers for the four frozen DNS provider source formats."""
import base64
from html.parser import HTMLParser
import ipaddress
import re
from urllib.parse import urlsplit

from core import CatalogError, canonical_host, public_ipv4, validate_path

MAX_ROWS = 10000
MAX_ROW = 8192
MAX_STAMP = 4096
MAX_COLUMNS = 32
MAX_ROWSPAN = 16
MAX_SCHEDULED_CELLS = 100000


def _text(raw):
    if not isinstance(raw, bytes) or len(raw) > 8 * 1024 * 1024:
        raise CatalogError("source-size")
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise CatalogError("source-utf8") from error


def _candidate(source, provider, host=None, ips=(), transport=None,
               filtering="unknown", logging="unknown"):
    if not isinstance(provider, str) or not provider.strip() or len(provider) > 128:
        raise CatalogError("invalid-provider-label")
    result = {"source_id": source, "lineage_group": source, "provider": provider.strip(),
              "name": canonical_host(host) if host else None,
              "ipv4": sorted(set(ips)), "transports": [],
              "filtering": filtering, "logging": logging}
    if transport:
        result["transports"] = [transport]
    return result


def _endpoint(url, default_scheme="https"):
    if not isinstance(url, str) or len(url) > 512 or "|" in url:
        return None
    value = url.strip().strip("`<> ")
    if not value:
        return None
    if "tls://" in value:
        pass
    elif "://" not in value:
        value = default_scheme + "://" + value
    try:
        parsed = urlsplit(value)
        host = canonical_host(parsed.hostname or "")
        port = parsed.port
    except (ValueError, CatalogError):
        return None
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        return None
    expected_authority = (parsed.hostname or "").casefold()
    if port is not None:
        expected_authority += ":" + str(port)
    if parsed.netloc.casefold() != expected_authority:
        return None
    if parsed.scheme == "https":
        if port not in (None, 443):
            return None
        try:
            path = validate_path(parsed.path or "/")
            if parsed.query:
                raise CatalogError("tracking-query")
        except CatalogError:
            return None
        return host, {"protocol": "doh", "port": 443, "path": path, "method": "GET"}
    if parsed.scheme == "tls":
        if parsed.path not in ("", "/") or parsed.query or port not in (None, 853):
            return None
        return host, {"protocol": "dot", "port": 853, "path": None, "method": None}
    return None


def _split_markdown_row(line):
    value = line.strip()
    if value.startswith("|") and value.endswith("|") and len(value) > MAX_ROW:
        raise CatalogError("markdown-row-size")
    if len(value) > MAX_ROW or not value.startswith("|") or not value.endswith("|"):
        return None
    fields = [part.strip() for part in value[1:-1].split("|")]
    if len(fields) > MAX_COLUMNS:
        raise CatalogError("markdown-columns")
    return fields


def _markdown_tables(text):
    tables = []
    lines = text.splitlines()
    if len(lines) > MAX_ROWS:
        raise CatalogError("row-limit")
    index = 0
    while index + 1 < len(lines):
        headers = _split_markdown_row(lines[index])
        divider = _split_markdown_row(lines[index + 1])
        if (headers and divider and len(headers) == len(divider) and
                all(re.fullmatch(r":?-{3,}:?", cell) for cell in divider)):
            rows = []
            index += 2
            while index < len(lines):
                cells = _split_markdown_row(lines[index])
                if not cells:
                    break
                if len(cells) == len(headers):
                    rows.append(dict(zip([cell.casefold() for cell in headers], cells)))
                index += 1
            tables.append(rows)
        index += 1
    return tables


def parse_dnscrypt(raw, signature, trusted_key=None):
    from minisign import TRUSTED_KEY, verify_dnscrypt_pair
    key = TRUSTED_KEY if trusted_key is None else trusted_key
    verify_dnscrypt_pair(raw, signature, key)
    text = _text(raw)
    if len(text.splitlines()) > MAX_ROWS:
        raise CatalogError("row-limit")
    results = []
    provider = None
    for line in text.splitlines():
        heading = re.match(r"^##\s+(.+?)\s*#*\s*$", line)
        if heading:
            provider = heading.group(1).strip()
            continue
        if provider is None:
            continue
        if len(line) > MAX_ROW:
            raise CatalogError("dnscrypt-row-size")
        for stamp_text in re.findall(r"sdns://([A-Za-z0-9_-]+)", line):
            candidate = parse_dns_stamp(stamp_text, provider)
            if candidate:
                results.append(_candidate("dnscrypt", provider, candidate["name"],
                                          candidate["ipv4"], candidate["transport"],
                                          candidate["filtering"], candidate["logging"]))
    return results


def _stamp_field(raw, cursor, *, allow_empty=False):
    if cursor >= len(raw):
        raise CatalogError("truncated-stamp")
    size = raw[cursor]
    cursor += 1
    if size > 512 or cursor + size > len(raw) or (not allow_empty and size == 0):
        raise CatalogError("invalid-stamp-field")
    try:
        value = raw[cursor:cursor + size].decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise CatalogError("invalid-stamp-utf8") from error
    return value, cursor + size


def _stamp_host_port(value, default_port):
    host = value
    port = default_port
    if ":" in value:
        if value.count(":") != 1:
            return None
        host, port_text = value.rsplit(":", 1)
        if not port_text.isdigit():
            return None
        port = int(port_text)
        if not 1 <= port <= 65535:
            return None
    try:
        return canonical_host(host), port
    except CatalogError:
        return None


def _stamp_vlp(raw, cursor):
    """Variable-length-prefixed array of the stamp specification: each item has a length
    byte, bit 0x80 means another item follows, an empty array is one zero-length item."""
    items = []
    while True:
        if cursor >= len(raw):
            raise CatalogError("truncated-stamp")
        head = raw[cursor]
        size = head & 0x7F
        cursor += 1
        if cursor + size > len(raw):
            raise CatalogError("invalid-stamp-field")
        items.append(raw[cursor:cursor + size])
        cursor += size
        if len(items) > 16:
            raise CatalogError("stamp-bootstrap-limit")
        if not head & 0x80:
            return items, cursor


def _stamp_bootstraps(raw):
    if not raw:
        return []
    items, cursor = _stamp_vlp(raw, 0)
    if cursor != len(raw):
        raise CatalogError("invalid-stamp-bootstrap")
    values = []
    for item in items:
        if not item:
            continue
        try:
            text = item.decode("ascii", errors="strict")
        except UnicodeDecodeError as error:
            raise CatalogError("invalid-stamp-bootstrap") from error
        if text.startswith("[") or text.count(":") > 1:
            continue
        try:
            values.append(public_ipv4(text.rsplit(":", 1)[0] if ":" in text else text))
        except CatalogError as error:
            raise CatalogError("invalid-stamp-bootstrap") from error
    return values


def parse_dns_stamp(encoded, provider="dnscrypt"):
    if not isinstance(encoded, str) or len(encoded) > MAX_STAMP:
        raise CatalogError("stamp-size")
    try:
        raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4),
                               altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise CatalogError("invalid-stamp-base64") from error
    if len(raw) < 10:
        raise CatalogError("short-stamp")
    protocol = raw[0]
    if protocol not in (2, 3):
        return None
    properties = int.from_bytes(raw[1:9], "little")
    default_port = 443 if protocol == 2 else 853
    address_text, cursor = _stamp_field(raw, 9, allow_empty=True)
    if cursor >= len(raw):
        raise CatalogError("invalid-stamp-hash-terminator")
    try:
        hash_items, cursor = _stamp_vlp(raw, cursor)
    except CatalogError as error:
        raise CatalogError("invalid-stamp-hash") from error
    hashes = [item for item in hash_items if item]
    if len(hashes) > 8:
        raise CatalogError("invalid-stamp-hash-limit")
    if any(len(item) != 32 for item in hashes):
        raise CatalogError("invalid-stamp-hash")
    try:
        name_text, cursor = _stamp_field(raw, cursor)
        named = _stamp_host_port(name_text, default_port)
        if named is None or named[1] != default_port:
            return None
        host = named[0]
        path = None
        if protocol == 2:
            path, cursor = _stamp_field(raw, cursor)
            validate_path(path)
        bootstraps = _stamp_bootstraps(raw[cursor:])
    except CatalogError as error:
        raise CatalogError("invalid-stamp-layout") from error
    addresses = []
    if address_text:
        address_part = address_text
        address_port = default_port
        if ":" in address_text:
            if address_text.count(":") != 1:
                return None
            address_part, port_text = address_text.rsplit(":", 1)
            if not port_text.isdigit():
                return None
            address_port = int(port_text)
        if address_port != default_port:
            return None
        try:
            address = ipaddress.ip_address(address_part)
        except ValueError:
            try:
                canonical_host(address_part)
            except CatalogError:
                return None
        else:
            if isinstance(address, ipaddress.IPv4Address):
                try:
                    addresses.append(public_ipv4(str(address)))
                except CatalogError:
                    return None
    addresses.extend(bootstraps)
    if protocol == 2:
        transport = {"protocol": "doh", "port": 443, "path": path, "method": "GET"}
    else:
        transport = {"protocol": "dot", "port": 853, "path": None, "method": None}
    filtering = "unfiltered" if properties & 4 else "unknown"
    logging = "no-logs" if properties & 2 else "unknown"
    return {"provider": provider, "name": host, "ipv4": sorted(set(addresses)),
            "transport": transport, "filtering": filtering, "logging": logging,
            "dnssec": bool(properties & 1)}



def _label(value):
    """Provider label of a table cell: markdown link text, no markup, at most 128 characters."""
    text = _cell_text(value)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip(" *_`")
    return text[:128]


def _cell_text(value):
    return re.sub(r"<[^>]*>", "", value).replace("&nbsp;", " ").strip()


def parse_curlwiki(raw):
    text = _text(raw)
    results = []
    for table in _markdown_tables(text):
        for row in table:
            name = row.get("name") or row.get("provider")
            url_value = row.get("doh url") or row.get("url")
            if not name or not url_value:
                continue
            urls = re.split(r"<br\s*/?>", url_value, flags=re.IGNORECASE)
            filtering = "unknown"
            marker = (row.get("no filter?", "") or "").strip().casefold()
            if marker in {"yes", "true", "✓", ":heavy_check_mark:"}:
                filtering = "unfiltered"
            elif marker in {"no", "false", "✗", "x", ":x:"}:
                filtering = "filtering"
            logging = "unknown"
            log_marker = (row.get("no logging?", "") or "").strip().casefold()
            if log_marker in {"yes", "true", "✓", ":heavy_check_mark:"}:
                logging = "no-logs"
            elif log_marker in {"no", "false", "✗", "x", ":x:"}:
                logging = "logs"
            for segment in urls:
                for match in re.findall(r"https?://[^\s|<>`]+", segment):
                    parsed = _endpoint(match.rstrip(".,;:!?)]}'\""))
                    if parsed:
                        results.append(_candidate("curlwiki", _label(name) or parsed[0], parsed[0], (),
                                                  parsed[1], filtering, logging))
    return results


def parse_adguard(raw):
    text = _text(raw)
    results = []
    for table in _markdown_tables(text):
        for row in table:
            address = row.get("address") or row.get("url")
            protocol = (row.get("protocol") or "").casefold()
            parsed = _endpoint(address) if address else None
            if parsed is None and address and protocol in {"dns-over-tls", "dot", "tls"}:
                parsed = _endpoint("tls://" + address.strip("` "))
            if parsed:
                name = row.get("name") or row.get("provider")
                label = (_label(name) if name else "") or parsed[0]
                results.append(_candidate("adguard", label, parsed[0], (), parsed[1]))
    return results


class _TableParser(HTMLParser):
    """Bounded HTML table reader that expands colspan and rowspan into a grid."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows = []
        self.row = None
        self.row_index = 0
        self.cell = None
        self.cell_size = 0
        self.span = (1, 1)
        self.pending = {}
        self.scheduled = 0

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            if self.row is not None or len(self.rows) >= MAX_ROWS:
                raise CatalogError("html-row-limit")
            self.row = dict(self.pending.pop(self.row_index, {}))
        elif tag in {"th", "td"} and self.row is not None:
            if self.cell is not None:
                raise CatalogError("html-cell-limit")
            self.cell = []
            self.cell_size = 0
            attributes = dict(attrs)
            try:
                colspan = int(attributes.get("colspan") or 1)
                rowspan = int(attributes.get("rowspan") or 1)
            except (TypeError, ValueError):
                raise CatalogError("html-span-invalid") from None
            if not 1 <= colspan <= MAX_COLUMNS or not 1 <= rowspan <= MAX_ROWSPAN:
                raise CatalogError("html-span-invalid")
            self.span = (colspan, rowspan)

    def handle_data(self, data):
        if self.cell is not None:
            self.cell_size += len(data)
            if self.cell_size > MAX_ROW:
                raise CatalogError("html-cell-size")
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag in {"th", "td"} and self.cell is not None and self.row is not None:
            span, vspan = self.span
            column = 0
            while column + span <= MAX_COLUMNS:
                if all(column + offset not in self.row for offset in range(span)):
                    break
                column += 1
            else:
                raise CatalogError("html-cell-limit")
            if self.scheduled + span * vspan > MAX_SCHEDULED_CELLS:
                raise CatalogError("html-cell-limit")
            self.scheduled += span * vspan
            text = " ".join("".join(self.cell).split())
            for offset in range(span):
                self.row[column + offset] = text
                for extra in range(1, vspan):
                    future = self.pending.setdefault(self.row_index + extra, {})
                    future[column + offset] = text
            self.cell = None
            self.cell_size = 0
        elif tag == "tr" and self.row is not None:
            width = max(self.row) + 1 if self.row else 0
            self.rows.append([self.row.get(column, "") for column in range(width)])
            self.row = None
            self.row_index += 1


def _ip_values(value):
    results = []
    for token in re.findall(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", value):
        try:
            results.append(public_ipv4(token))
        except CatalogError:
            continue
    return sorted(set(results))


def parse_dnsprivacy(raw):
    parser = _TableParser()
    parser.feed(_text(raw))
    if parser.row is not None or parser.cell is not None:
        raise CatalogError("truncated-html-table")
    results = []
    current_headers = None
    for cells in parser.rows:
        if not cells:
            continue
        lowered = [cell.casefold() for cell in cells]
        if any("hosted by" in cell for cell in lowered) and any(
                "hostname" in cell or "url" in cell for cell in lowered):
            current_headers = lowered
            continue
        if current_headers is None or len(cells) != len(current_headers):
            current_headers = None
            continue
        row = dict(zip(current_headers, cells))
        provider = row.get("hosted by") or "dnsprivacy"
        url = row.get("url")
        ips = _ip_values(row.get("ip addresses", ""))
        hostname = row.get("hostname for tls authentication", "")
        parsed = _endpoint(url) if url else None
        if parsed:
            host, transport = parsed
            results.append(_candidate("dnsprivacy", provider, host, ips, transport))
        elif hostname:
            try:
                host = canonical_host(hostname)
            except CatalogError:
                continue
            port_text = row.get("tls ports", "853")
            if "853" not in re.findall(r"[0-9]+", port_text):
                continue
            transport = {"protocol": "dot", "port": 853, "path": None, "method": None}
            results.append(_candidate("dnsprivacy", provider, host, ips, transport))
    return results
