//! Strict parser for the compiler-emitted, bounded catalog subset.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::OnceLock;

use super::super::select::descriptor::{EndpointDesc, EndpointKind, OperatorId, ProviderId};
use super::json::{MAX_PROFILES, Parser, Value};

const INPUT: &[u8] = include_bytes!("../../../../../resolver-catalog/entries/eligible.json");
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENDPOINTS: usize = 256;

/// A fixed error; catalog content is never copied into diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct CatalogError;

/// Parsed catalog descriptors plus literal snapshot counts.
#[derive(Clone)]
pub(in super::super) struct Catalog {
    pub(in super::super) descriptors: Vec<EndpointDesc>,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a snapshot count that only the catalog tests read"
        )
    )]
    pub(in super::super) profiles: usize,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a snapshot count that only the catalog tests read"
        )
    )]
    pub(in super::super) distinct_ips: usize,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a snapshot count that only the catalog tests read"
        )
    )]
    pub(in super::super) provider_ids: Vec<String>,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "a snapshot count that only the catalog tests read"
        )
    )]
    pub(in super::super) operator_ids: Vec<String>,
}

/// Parse the checked-in catalog once per process.
pub(in super::super) fn embedded() -> Result<&'static Catalog, CatalogError> {
    static CATALOG: OnceLock<Result<Catalog, CatalogError>> = OnceLock::new();
    CATALOG
        .get_or_init(|| parse(INPUT))
        .as_ref()
        .map_err(|error| *error)
}

pub(super) fn parse(bytes: &[u8]) -> Result<Catalog, CatalogError> {
    if bytes.len() > MAX_BYTES || std::str::from_utf8(bytes).is_err() {
        return Err(CatalogError);
    }
    let value = Parser::new(bytes).parse()?;
    let mut root = fields(value, &["catalog_version", "as_of", "profiles"])?;
    if number(take(&root, "catalog_version")?)? != 1 {
        return Err(CatalogError);
    }
    let as_of = string(take(&root, "as_of")?)?.to_owned();
    date(&as_of)?;
    let Value::Array(profiles) = root.remove("profiles").ok_or(CatalogError)? else {
        return Err(CatalogError);
    };
    if profiles.len() > MAX_PROFILES {
        return Err(CatalogError);
    }
    let mut descriptors = Vec::new();
    let mut ips_seen = HashSet::new();
    let mut providers = HashMap::new();
    let mut operators = HashMap::new();
    let mut endpoint_count = 0usize;
    let mut profile_names = HashSet::new();
    let mut expanded_profiles = 0usize;
    for profile_value in profiles {
        expanded_profiles += 1;
        if expanded_profiles > MAX_PROFILES {
            return Err(CatalogError);
        }
        let parsed = profile(profile_value, &as_of)?;
        if !profile_names.insert((parsed.provider.clone(), parsed.name.clone())) {
            return Err(CatalogError);
        }
        let expanded = parsed
            .ips
            .len()
            .checked_mul(parsed.transports.len())
            .ok_or(CatalogError)?;
        endpoint_count = endpoint_count.checked_add(expanded).ok_or(CatalogError)?;
        if endpoint_count > MAX_ENDPOINTS {
            return Err(CatalogError);
        }
        let provider = intern(&mut providers, &parsed.provider)?;
        let operator = intern(&mut operators, &parsed.operator)?;
        for ip in parsed.ips {
            ips_seen.insert(ip);
            for transport in &parsed.transports {
                descriptors.push(EndpointDesc {
                    provider: ProviderId(provider),
                    operator: OperatorId(operator),
                    tls_name: parsed.name.clone(),
                    ip,
                    port: transport.port(),
                    kind: transport.kind(),
                    region: None,
                });
            }
        }
    }
    let provider_ids = indexed_ids(providers)?;
    let operator_ids = indexed_ids(operators)?;
    Ok(Catalog {
        descriptors,
        profiles: profile_names.len(),
        distinct_ips: ips_seen.len(),
        provider_ids,
        operator_ids,
    })
}

struct Profile {
    provider: String,
    operator: String,
    name: String,
    ips: Vec<Ipv4Addr>,
    transports: Vec<Transport>,
}

#[derive(Clone, PartialEq, Eq)]
enum Transport {
    Doh { path: String, method: String },
    Dot,
}

impl Transport {
    fn kind(&self) -> EndpointKind {
        match self {
            Self::Doh { path, method } if method == "GET" => {
                EndpointKind::DohGet { path: path.clone() }
            }
            Self::Doh { path, .. } => EndpointKind::Doh { path: path.clone() },
            Self::Dot => EndpointKind::Dot,
        }
    }

    fn port(&self) -> u16 {
        match self {
            Self::Doh { .. } => 443,
            Self::Dot => 853,
        }
    }

    fn lineage_key(&self) -> String {
        match self {
            Self::Doh { path, .. } => format!("doh:443:{path}"),
            Self::Dot => "dot:853:-".to_owned(),
        }
    }
}

fn profile(value: Value, as_of: &str) -> Result<Profile, CatalogError> {
    let names = [
        "provider_id",
        "operator_id",
        "name",
        "ipv4",
        "transports",
        "jurisdiction",
        "filtering",
        "logging",
        "source_ids",
        "lineage_groups",
        "transport_lineages",
        "upstream_digest",
        "added",
        "reviewed",
        "eligibility",
    ];
    let row = fields(value, &names)?;
    let provider = id(take(&row, "provider_id")?, "dns-")?;
    let operator = id(take(&row, "operator_id")?, "op-")?;
    let name = host(string(take(&row, "name")?)?)?;
    let ips = ips(take(&row, "ipv4")?)?;
    let transports = transports(take(&row, "transports")?)?;
    let jurisdiction = string(take(&row, "jurisdiction")?)?;
    if jurisdiction != "unknown"
        && (jurisdiction.len() != 2 || !jurisdiction.bytes().all(|byte| byte.is_ascii_uppercase()))
    {
        return Err(CatalogError);
    }
    let filtering = enum_value(
        take(&row, "filtering")?,
        &["unknown", "unfiltered", "filtering"],
    )?
    .to_owned();
    enum_value(take(&row, "logging")?, &["unknown", "no-logs", "logs"])?;
    let sources = lineages(take(&row, "source_ids")?)?;
    let groups = lineages(take(&row, "lineage_groups")?)?;
    let evidence = evidence(take(&row, "transport_lineages")?)?;
    let digest = string(take(&row, "upstream_digest")?)?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(CatalogError);
    }
    let added = string(take(&row, "added")?)?;
    let reviewed = string(take(&row, "reviewed")?)?;
    date(added)?;
    date(reviewed)?;
    if added > reviewed || reviewed > as_of {
        return Err(CatalogError);
    }
    let eligibility = fields(take(&row, "eligibility")?.clone(), &["state", "reason"])?;
    let state = enum_value(take(&eligibility, "state")?, &["eligible"])?.to_owned();
    let reason = enum_value(
        take(&eligibility, "reason")?,
        &["corroborated-unfiltered", "listed-not-filtering"],
    )?
    .to_owned();
    if filtering == "filtering" || ips.is_empty() || sources.is_empty() || groups.is_empty() {
        return Err(CatalogError);
    }
    let transport_keys: HashSet<String> = transports.iter().map(Transport::lineage_key).collect();
    if evidence.keys().cloned().collect::<HashSet<_>>() != transport_keys {
        return Err(CatalogError);
    }
    let attested: HashSet<&str> = evidence
        .values()
        .flat_map(|items| items.iter())
        .map(String::as_str)
        .collect();
    if attested != groups.iter().map(String::as_str).collect() {
        return Err(CatalogError);
    }
    let corroborated = filtering == "unfiltered" && evidence.values().any(|items| items.len() > 1);
    if (reason == "corroborated-unfiltered") != corroborated
        || (reason == "corroborated-unfiltered" && groups.len() < 2)
        || (reason == "corroborated-unfiltered" && filtering != "unfiltered")
    {
        return Err(CatalogError);
    }
    if state != "eligible" {
        return Err(CatalogError);
    }
    Ok(Profile {
        provider,
        operator,
        name,
        ips,
        transports,
    })
}

fn fields(value: Value, expected: &[&str]) -> Result<HashMap<String, Value>, CatalogError> {
    let Value::Object(fields) = value else {
        return Err(CatalogError);
    };
    if fields.len() != expected.len()
        || fields.keys().any(|name| !expected.contains(&name.as_str()))
    {
        return Err(CatalogError);
    }
    Ok(fields)
}

fn take<'a>(fields: &'a HashMap<String, Value>, name: &str) -> Result<&'a Value, CatalogError> {
    fields.get(name).ok_or(CatalogError)
}

fn array(value: &Value) -> Result<&[Value], CatalogError> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(CatalogError),
    }
}

fn string(value: &Value) -> Result<&str, CatalogError> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(CatalogError),
    }
}

fn number(value: &Value) -> Result<u64, CatalogError> {
    match value {
        Value::Number(number) => Ok(*number),
        _ => Err(CatalogError),
    }
}

fn enum_value<'a>(value: &'a Value, allowed: &[&str]) -> Result<&'a str, CatalogError> {
    let text = string(value)?;
    if allowed.contains(&text) {
        Ok(text)
    } else {
        Err(CatalogError)
    }
}

fn id(value: &Value, prefix: &str) -> Result<String, CatalogError> {
    let id = string(value)?;
    if !id.starts_with(prefix)
        || id.len() != prefix.len() + 20
        || !id[prefix.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CatalogError);
    }
    Ok(id.to_owned())
}

fn host(value: &str) -> Result<String, CatalogError> {
    if value.len() > 253
        || value.is_empty()
        || !value.is_ascii()
        || value != value.to_ascii_lowercase()
        || value.ends_with('.')
    {
        return Err(CatalogError);
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        })
        || value.parse::<Ipv4Addr>().is_ok()
    {
        return Err(CatalogError);
    }
    Ok(value.to_owned())
}

fn ips(value: &Value) -> Result<Vec<Ipv4Addr>, CatalogError> {
    let values = array(value)?;
    if values.is_empty() || values.len() > 16 {
        return Err(CatalogError);
    }
    let mut output = Vec::with_capacity(values.len());
    for value in values {
        let text = string(value)?;
        let ip = text.parse::<Ipv4Addr>().map_err(|_| CatalogError)?;
        if ip.to_string() != text || denied(ip) || output.contains(&ip) {
            return Err(CatalogError);
        }
        output.push(ip);
    }
    Ok(output)
}

fn denied(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192
            && (b == 168
                || (b == 0 && (c == 0 || c == 2))
                || (b == 31 && c == 196)
                || (b == 52 && c == 193)
                || (b == 88 && c == 99)
                || (b == 175 && c == 48)))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113)
}

fn transports(value: &Value) -> Result<Vec<Transport>, CatalogError> {
    let values = array(value)?;
    if values.is_empty() || values.len() > 8 {
        return Err(CatalogError);
    }
    let mut output = Vec::with_capacity(values.len());
    for value in values {
        let fields = fields(value.clone(), &["protocol", "port", "path", "method"])?;
        let protocol = string(take(&fields, "protocol")?)?;
        let port = number(take(&fields, "port")?)?;
        let path = take(&fields, "path")?;
        let method = take(&fields, "method")?;
        let transport = match protocol {
            "doh" if port == 443 => {
                let path = string(path)?;
                validate_path(path)?;
                let method = enum_value(method, &["GET", "POST"])?;
                Transport::Doh {
                    path: path.to_owned(),
                    method: method.to_owned(),
                }
            }
            "dot"
                if port == 853 && matches!(path, Value::Null) && matches!(method, Value::Null) =>
            {
                Transport::Dot
            }
            _ => return Err(CatalogError),
        };
        if output.contains(&transport)
            || output
                .iter()
                .any(|old: &Transport| old.lineage_key() == transport.lineage_key())
        {
            return Err(CatalogError);
        }
        output.push(transport);
    }
    Ok(output)
}

fn validate_path(path: &str) -> Result<(), CatalogError> {
    if path.is_empty()
        || path.len() > 256
        || !path.starts_with('/')
        || !path.bytes().all(|byte| (33..=126).contains(&byte))
        || ["#", "@", "\\", "//", "?"]
            .iter()
            .any(|part| path.contains(part))
    {
        return Err(CatalogError);
    }
    Ok(())
}

fn lineages(value: &Value) -> Result<Vec<String>, CatalogError> {
    const VALID: &[&str] = &["dnscrypt", "curlwiki", "adguard", "dnsprivacy"];
    let values = array(value)?;
    if values.is_empty() || values.len() > 4 {
        return Err(CatalogError);
    }
    let mut output = Vec::new();
    for value in values {
        let lineage = enum_value(value, VALID)?.to_owned();
        if output.contains(&lineage) {
            return Err(CatalogError);
        }
        if output.last().is_some_and(|prior| prior > &lineage) {
            return Err(CatalogError);
        }
        output.push(lineage);
    }
    Ok(output)
}

fn evidence(value: &Value) -> Result<HashMap<String, Vec<String>>, CatalogError> {
    let Value::Object(fields) = value else {
        return Err(CatalogError);
    };
    if fields.is_empty() || fields.len() > 8 {
        return Err(CatalogError);
    }
    let mut output = HashMap::new();
    for (key, value) in fields {
        let lineages = lineages(value)?;
        output.insert(key.to_owned(), lineages);
    }
    Ok(output)
}

fn date(value: &str) -> Result<(), CatalogError> {
    if value.len() != 10
        || !value.bytes().enumerate().all(|(index, byte)| {
            if index == 4 || index == 7 {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return Err(CatalogError);
    }
    let year = value[0..4].parse::<u32>().map_err(|_| CatalogError)?;
    let month = value[5..7].parse::<u32>().map_err(|_| CatalogError)?;
    let day = value[8..10].parse::<u32>().map_err(|_| CatalogError)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(CatalogError),
    };
    if day == 0 || day > days {
        return Err(CatalogError);
    }
    Ok(())
}

fn indexed_ids(values: HashMap<String, u64>) -> Result<Vec<String>, CatalogError> {
    let mut ids = vec![String::new(); values.len()];
    for (id, index) in values {
        let slot = ids
            .get_mut(usize::try_from(index).map_err(|_| CatalogError)?)
            .ok_or(CatalogError)?;
        *slot = id;
    }
    if ids.iter().any(String::is_empty) {
        return Err(CatalogError);
    }
    Ok(ids)
}

fn intern(values: &mut HashMap<String, u64>, value: &str) -> Result<u64, CatalogError> {
    if let Some(index) = values.get(value) {
        return Ok(*index);
    }
    let index = u64::try_from(values.len()).map_err(|_| CatalogError)?;
    values.insert(value.to_owned(), index);
    Ok(index)
}
