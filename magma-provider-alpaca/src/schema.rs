use std::collections::BTreeMap;

use magma_cty::CtyType;
use magma_provider_api::ProviderSchema;

pub const ACCOUNT_CONFIGURATION: &str = "alpaca_account_configuration";
pub const WATCHLIST: &str = "alpaca_watchlist";
pub const ACCOUNT: &str = "alpaca_account";
pub const ACCOUNT_ID: &str = "account";

pub(crate) const SETTINGS: &[&str] = &[
    "disable_overnight_trading",
    "fractional_trading",
    "max_margin_multiplier",
    "max_options_trading_level",
    "no_shorting",
    "ptp_no_exception_entry",
    "suspend_trade",
    "trade_confirm_email",
];

fn setting_type(name: &str) -> CtyType {
    match name {
        "max_margin_multiplier" | "trade_confirm_email" => CtyType::String,
        "max_options_trading_level" => CtyType::Number,
        _ => CtyType::Bool,
    }
}

fn object(fields: impl IntoIterator<Item = (&'static str, CtyType)>) -> CtyType {
    CtyType::object(fields.into_iter().map(|(k, t)| (k.to_string(), t)))
}

#[must_use]
pub fn schema() -> ProviderSchema {
    let settings = SETTINGS
        .iter()
        .map(|k| (*k, setting_type(k)))
        .chain([("id", CtyType::String)]);
    let resources = BTreeMap::from([
        (ACCOUNT_CONFIGURATION.to_string(), object(settings)),
        (
            WATCHLIST.to_string(),
            object([
                ("id", CtyType::String),
                ("name", CtyType::String),
                ("symbols", CtyType::list(CtyType::String)),
            ]),
        ),
    ]);
    let account = object([
        ("account_blocked", CtyType::Bool),
        ("cash", CtyType::String),
        ("currency", CtyType::String),
        ("equity", CtyType::String),
        ("id", CtyType::String),
        ("multiplier", CtyType::String),
        ("pending_transfer_in", CtyType::String),
        ("shorting_enabled", CtyType::Bool),
        ("status", CtyType::String),
        ("trade_suspended_by_user", CtyType::Bool),
        ("trading_blocked", CtyType::Bool),
        ("transfers_blocked", CtyType::Bool),
    ]);
    ProviderSchema {
        provider_config: object([
            ("environment", CtyType::String),
            ("key_id", CtyType::String),
            ("secret_key", CtyType::String),
        ]),
        resource_versions: resources.keys().map(|k| (k.clone(), 0)).collect(),
        resources,
        data_sources: BTreeMap::from([(ACCOUNT.to_string(), account)]),
    }
}
