use std::collections::BTreeMap;

use magma_cty::CtyType;
use magma_provider_api::ProviderSchema;

pub const ENTRY: &str = "residue_entry";

pub(crate) const REQUIRED: &[&str] = &[
    "name",
    "endpoint",
    "find_path",
    "find_body",
    "find_list",
    "drop_path",
    "drop_body",
];

pub(crate) const SIGN_IN: &[&str] = &["sign_in_path", "sign_in_body", "sign_in_token"];

pub(crate) const AWS: &[&str] = &["aws_service", "aws_region", "find_target", "drop_target"];

pub(crate) const OPTIONAL: &[&str] = &[
    "before",
    "find_ends",
    "find_has",
    "find_key",
    "id",
    "role_arn",
];

pub(crate) const NUMBERS: &[&str] = &["wait_seconds", "every_seconds"];

fn object(fields: impl IntoIterator<Item = (&'static str, CtyType)>) -> CtyType {
    CtyType::object(fields.into_iter().map(|(k, t)| (k.to_string(), t)))
}

#[must_use]
pub fn schema() -> ProviderSchema {
    let entry = object(
        REQUIRED
            .iter()
            .chain(SIGN_IN)
            .chain(AWS)
            .chain(OPTIONAL)
            .map(|k| (*k, CtyType::String))
            .chain(NUMBERS.iter().map(|k| (*k, CtyType::Number))),
    );
    let resources = BTreeMap::from([(ENTRY.to_string(), entry)]);
    ProviderSchema {
        provider_config: object([
            ("role_arn", CtyType::String),
            ("session_name", CtyType::String),
            ("sts_endpoint", CtyType::String),
            ("token_file", CtyType::String),
        ]),
        resource_versions: resources.keys().map(|k| (k.clone(), 0)).collect(),
        resources,
        data_sources: BTreeMap::new(),
    }
}
