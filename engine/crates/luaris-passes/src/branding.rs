//! Seeded customer-visible branding for the outermost protected output.

use crate::shell_rng::ShellRng;

pub const LUARIS_SITE_URL: &str = "https://luaris.xyz";
pub const LUARIS_DISCORD_INVITE_URL: &str = "https://discord.gg/tr5gvMTCPc";

pub const LUARIS_BRAND_ACTIONS: [&str; 10] = [
    "protected",
    "secured",
    "obfuscated",
    "guarded",
    "locked",
    "defended",
    "shielded",
    "hardened",
    "sealed",
    "fortified",
];

pub fn runtime_brand_messages() -> impl Iterator<Item = String> {
    LUARIS_BRAND_ACTIONS
        .into_iter()
        .map(|action| format!("{action} with {LUARIS_SITE_URL}"))
}

pub fn luaris_brand_action_for_seed(seed: u64) -> &'static str {
    let mut rng = ShellRng::new(seed ^ 0x000C_1F3A_5EED);
    LUARIS_BRAND_ACTIONS[rng.pick(LUARIS_BRAND_ACTIONS.len())]
}

pub fn luaris_output_header(seed: u64) -> String {
    let action = capitalize(luaris_brand_action_for_seed(seed));
    format!("--[[\n{action} with {LUARIS_SITE_URL}\nDiscord: {LUARIS_DISCORD_INVITE_URL}\n--]]")
}

pub fn prepend_luaris_output_header(output: &str, seed: u64) -> String {
    format!("{}\n{output}", luaris_output_header(seed))
}

/// Remove only a header that exactly matches Luaris's branded comment shape.
/// Unrelated leading long comments are returned byte-for-byte unchanged.
pub fn strip_luaris_output_header(output: &str) -> &str {
    if !output.starts_with("--[[\n") {
        return output;
    }
    let Some(close) = output.find("\n--]]\n") else {
        return output;
    };
    let header = &output[..close + "\n--]]".len()];
    if !header.contains(&format!("with {LUARIS_SITE_URL}\n"))
        || !header.contains(&format!("Discord: {LUARIS_DISCORD_INVITE_URL}"))
    {
        return output;
    }
    &output[close + "\n--]]\n".len()..]
}

pub fn capitalize(value: &str) -> String {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    first.to_uppercase().chain(chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn header_is_deterministic_valid_and_reversible() {
        let body = "return(function()end)()";
        let output = prepend_luaris_output_header(body, 99);
        assert_eq!(output, prepend_luaris_output_header(body, 99));
        assert_eq!(strip_luaris_output_header(&output), body);
        assert!(output.starts_with("--[[\n"));
        assert!(output.contains(LUARIS_SITE_URL));
        assert!(output.contains(LUARIS_DISCORD_INVITE_URL));
    }

    #[test]
    fn seed_changes_the_signature() {
        let signatures = (1..=24)
            .map(luaris_brand_action_for_seed)
            .collect::<HashSet<_>>();
        assert!(signatures.len() > 1);
    }

    #[test]
    fn unrelated_comments_are_never_stripped() {
        let source = "--[[\nMy own header\n--]]\nprint(1)";
        assert_eq!(strip_luaris_output_header(source), source);
    }
}
