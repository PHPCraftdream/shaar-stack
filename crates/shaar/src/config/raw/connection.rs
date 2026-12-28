use super::*;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectionFile {
    #[serde(default)]
    check_interval_ms: RawInteger,
    #[serde(default)]
    path_idle_ms: RawInteger,
    #[serde(default)]
    idle_ms: RawInteger,
    #[serde(default)]
    loss_grace_ms: RawInteger,
    #[serde(default)]
    retry_base_ms: RawInteger,
    #[serde(default)]
    retry_cap_ms: RawInteger,
    #[serde(default)]
    maintenance_cap_ms: RawInteger,
    #[serde(default)]
    max_attempts: RawInteger,
    #[serde(default)]
    slow_failover: RawBoolean,
}

impl ConnectionFile {
    pub(crate) fn settings(self) -> Result<crate::ConnectionSettings, ConfigError> {
        fn parse(field: &'static str, raw: RawInteger) -> Result<Option<u64>, ConfigError> {
            parse_count(field, raw).map(|value| value.map(|number| u64::from(number.get())))
        }

        let mut settings = crate::ConnectionSettings::default();
        if let Some(value) = parse("connection.check_interval_ms", self.check_interval_ms)? {
            settings.check_interval_ms = value;
        }
        if let Some(value) = parse("connection.path_idle_ms", self.path_idle_ms)? {
            settings.path_idle_ms = value;
        }
        if let Some(value) = parse("connection.idle_ms", self.idle_ms)? {
            settings.idle_ms = value;
        }
        if let Some(value) = parse("connection.loss_grace_ms", self.loss_grace_ms)? {
            settings.loss_grace_ms = value;
        }
        if let Some(value) = parse("connection.retry_base_ms", self.retry_base_ms)? {
            settings.retry_base_ms = value;
        }
        if let Some(value) = parse("connection.retry_cap_ms", self.retry_cap_ms)? {
            settings.retry_cap_ms = value;
        }
        if let Some(value) = parse("connection.maintenance_cap_ms", self.maintenance_cap_ms)? {
            settings.maintenance_cap_ms = value;
        }
        if let Some(value) = parse("connection.max_attempts", self.max_attempts)? {
            settings.max_attempts = value;
        }
        if let Some(value) = parse_boolean("connection.slow_failover", self.slow_failover)? {
            settings.slow_failover = value;
        }
        Ok(settings)
    }
}
