//! LUARIS_LICENSE: bind startup to where and until when a build may run.
//!
//! A license names the Roblox experiences, places, creators and accounts a
//! build is for, and optionally an expiry time. Each license lowers to one
//! `LUARIS_PRECHECK`, so it is protected as its own program and its result
//! joins the key that decodes the main program: removing the comparison is not
//! enough to make an unlicensed copy start.
//!
//! This is a licensing control, not host attestation. The values come from the
//! running client, and a modified client can report whatever it likes.

use std::borrow::Cow;

use full_moon::ast::{Call, Expression, Field, FunctionArgs, FunctionCall, Prefix, Stmt, Suffix, TableConstructor};
use full_moon::visitors::Visitor;

use crate::util::parse_stmt;

const MACRO: &str = "LUARIS_LICENSE";
const MAX_IDS: usize = 64;
const MAX_ID: f64 = 9_007_199_254_740_991.0;
// Unix seconds from 2020-01-01 to 2200-01-01; anything else is a unit mistake.
const EXPIRES_RANGE: std::ops::RangeInclusive<u64> = 1_577_836_800..=7_258_118_400;
const BINDING_MODULUS: u64 = 16_777_212;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct License {
    /// `game.GameId` values (universes).
    pub games: Vec<u64>,
    /// `game.PlaceId` values.
    pub places: Vec<u64>,
    /// `game.CreatorId` values (the user or group that owns the experience).
    pub creators: Vec<u64>,
    /// `Players.LocalPlayer.UserId` values. Client scripts only.
    pub users: Vec<u64>,
    /// Unix seconds after which the build no longer starts.
    pub expires: Option<u64>,
}

impl License {
    pub fn is_empty(&self) -> bool {
        self.games.is_empty() && self.places.is_empty() && self.creators.is_empty() && self.users.is_empty() && self.expires.is_none()
    }

    pub fn validate(&self) -> Result<(), String> {
        for (name, ids) in [("games", &self.games), ("places", &self.places), ("creators", &self.creators), ("users", &self.users)] {
            if ids.len() > MAX_IDS {
                return Err(format!("{MACRO} accepts at most {MAX_IDS} {name}"));
            }
            if ids.iter().any(|&id| id == 0 || id as f64 > MAX_ID) {
                return Err(format!("{MACRO} {name} must be positive whole numbers"));
            }
        }
        if self.expires.is_some_and(|at| !EXPIRES_RANGE.contains(&at)) {
            return Err(format!("{MACRO} expires must be Unix seconds or a \"YYYY-MM-DD\" date between 2020 and 2200"));
        }
        if self.is_empty() {
            return Err(format!("{MACRO} needs at least one of games, places, creators, users or expires"));
        }
        Ok(())
    }

    /// The startup check. It reads only globals, so it must sit above every
    /// source local that could shadow `game`, `workspace` or `os`.
    fn check(&self, binding: u64) -> String {
        let mut body = String::from(
            "local function deny(reason) error(\"LUARIS_LICENSE: \"..reason,0) end\n\
             local function read(get) local ok,value=pcall(get) if ok then return value end return nil end\n",
        );
        for (ids, getter, reason) in [
            (&self.games, "game.GameId", "this experience is not licensed for this build"),
            (&self.places, "game.PlaceId", "this place is not licensed for this build"),
            (&self.creators, "game.CreatorId", "this creator is not licensed for this build"),
            (&self.users, "game:GetService(\"Players\").LocalPlayer.UserId", "this account is not licensed for this build"),
        ] {
            if ids.is_empty() {
                continue;
            }
            let allowed = ids.iter().map(|id| format!("value=={id}")).collect::<Vec<_>>().join(" or ");
            body.push_str(&format!("do local value=read(function() return {getter} end) if not ({allowed}) then deny(\"{reason}\") end end\n"));
        }
        if let Some(limit) = self.expires {
            // The replicated server clock is harder to move than the local one.
            body.push_str(&format!(
                "do local now=read(function() return workspace:GetServerTimeNow() end) if type(now)~=\"number\" then now=os.time() end \
                 if now>={limit} then deny(\"this build has expired\") end end\n"
            ));
        }
        format!("LUARIS_PRECHECK(function()\n{body}return {binding}\nend,{binding})\n")
    }
}

fn whole(expression: &Expression) -> Option<u64> {
    let Expression::Number(token) = expression else {
        return None;
    };
    let value = crate::numbers::parse_number(&token.token().to_string())?;
    (value.fract() == 0.0 && (1.0..=MAX_ID).contains(&value)).then_some(value as u64)
}

/// `"YYYY-MM-DD"` as the first second of that UTC day.
fn date(text: &str) -> Option<u64> {
    let mut parts = text.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return None;
    }
    let (year, month, day): (i64, i64, i64) = (year.parse().ok()?, month.parse().ok()?, day.parse().ok()?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month[month as usize - 1] {
        return None;
    }
    // Days from the civil date, proleptic Gregorian.
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    u64::try_from((era * 146_097 + day_of_era - 719_468) * 86_400).ok()
}

fn parse_table(table: &TableConstructor) -> Result<License, String> {
    let mut license = License::default();
    let mut seen = Vec::new();
    for field in table.fields() {
        let Field::NameKey { key, value, .. } = field else {
            return Err(format!("{MACRO} takes named fields: games, places, creators, users, expires"));
        };
        let name = key.token().to_string();
        if seen.contains(&name) {
            return Err(format!("{MACRO} lists {name} twice"));
        }
        seen.push(name.clone());
        if name == "expires" {
            let at = match value.as_ref() {
                Expression::String(token) => {
                    let text = token.token().to_string();
                    date(text.trim_matches(|quote| quote == '"' || quote == '\''))
                }
                other => whole(other),
            };
            license.expires = Some(at.ok_or_else(|| format!("{MACRO} expires must be Unix seconds or a \"YYYY-MM-DD\" date between 2020 and 2200"))?);
            continue;
        }
        let ids = match name.as_str() {
            "games" => &mut license.games,
            "places" => &mut license.places,
            "creators" => &mut license.creators,
            "users" => &mut license.users,
            _ => return Err(format!("{MACRO} does not have a field named {name}; use games, places, creators, users or expires")),
        };
        let Expression::TableConstructor(list) = value.as_ref() else {
            return Err(format!("{MACRO} {name} must be a list of literal ids, for example {name} = {{ 123456 }}"));
        };
        for item in list.fields() {
            let id = match item {
                Field::NoKey(expression) => whole(expression),
                _ => None,
            };
            ids.push(id.ok_or_else(|| format!("{MACRO} {name} must be positive whole-number literals"))?);
        }
        if ids.is_empty() {
            return Err(format!("{MACRO} {name} is empty; remove the field or list at least one id"));
        }
    }
    license.validate()?;
    Ok(license)
}

fn license_argument(call: &FunctionCall) -> Option<&TableConstructor> {
    let mut suffixes = call.suffixes();
    let (Some(Suffix::Call(Call::AnonymousCall(args))), None) = (suffixes.next(), suffixes.next()) else {
        return None;
    };
    match args {
        FunctionArgs::TableConstructor(table) => Some(table),
        FunctionArgs::Parentheses { arguments, .. } if arguments.len() == 1 => match arguments.iter().next()? {
            Expression::TableConstructor(table) => Some(table),
            _ => None,
        },
        _ => None,
    }
}

struct Calls<'a> {
    globals: &'a std::collections::HashMap<usize, String>,
    offsets: Vec<usize>,
}

impl Visitor for Calls<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if let Prefix::Name(name) = call.prefix() {
            let offset = name.token().start_position().bytes();
            if self.globals.get(&offset).is_some_and(|global| global == MACRO) {
                self.offsets.push(offset);
            }
        }
    }
}

/// Replace every chunk-level `LUARIS_LICENSE{...}` with a startup check at the
/// top of the chunk. `vm_enabled` mirrors the precheck requirement so the
/// error names the feature the customer used.
pub fn lower_licenses(source: &str, seed: u64, vm_enabled: bool) -> Result<Cow<'_, str>, String> {
    if !source.contains(MACRO) {
        return Ok(Cow::Borrowed(source));
    }
    let ast = luaris_ast::parse(source).map_err(|_| format!("{MACRO} could not be read because the source does not parse"))?.update_positions();
    let scope = crate::scope::analyze(&ast, 0);
    let mut calls = Calls { globals: &scope.global_reads, offsets: Vec::new() };
    calls.visit_ast(&ast);

    let mut licenses = Vec::new();
    let mut lowered = Vec::new();
    for statement in ast.nodes().stmts() {
        let Stmt::FunctionCall(call) = statement else {
            continue;
        };
        let Prefix::Name(name) = call.prefix() else {
            continue;
        };
        let offset = name.token().start_position().bytes();
        if !calls.offsets.contains(&offset) {
            continue;
        }
        let table = license_argument(call).ok_or_else(|| format!("{MACRO} takes one table, for example {MACRO}({{ games = {{ 123456 }}, expires = \"2027-01-31\" }})"))?;
        licenses.push(parse_table(table)?);
        lowered.push(offset);
    }
    if calls.offsets.len() != lowered.len() {
        return Err(format!("{MACRO} must be a statement at the top level of the script, outside any function or block"));
    }
    if licenses.is_empty() {
        return Ok(Cow::Borrowed(source));
    }
    if !vm_enabled {
        return Err(format!("{MACRO} needs the VM stage, which binds the license to startup"));
    }

    let checks = licenses.iter().enumerate().map(|(index, license)| {
        let mixed = (seed ^ 0x4C49_4345_4E53_4500).wrapping_add(index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        parse_stmt(&license.check(1 + (mixed >> 20) % BINDING_MODULUS)).expect("generated license check parses")
    });
    let mut statements = Vec::new();
    let mut checks = Some(checks);
    for (index, (statement, semicolon)) in ast.nodes().stmts_with_semicolon().enumerate() {
        // A chunk attribute marker must stay first; the checks go right after it.
        if index == 0 && crate::macros::is_attributes_call(statement) {
            statements.push((statement.clone(), semicolon.clone()));
            statements.extend(checks.take().into_iter().flatten().map(|check| (check, None)));
            continue;
        }
        statements.extend(checks.take().into_iter().flatten().map(|check| (check, None)));
        let is_license = matches!(statement, Stmt::FunctionCall(call)
            if matches!(call.prefix(), Prefix::Name(name) if lowered.contains(&name.token().start_position().bytes())));
        if !is_license {
            statements.push((statement.clone(), semicolon.clone()));
        }
    }
    statements.extend(checks.take().into_iter().flatten().map(|check| (check, None)));
    let block = ast.nodes().clone().with_stmts(statements);
    Ok(Cow::Owned(luaris_ast::print(&ast.with_nodes(block))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onyx_vm::language::tests::execute;

    fn lower(source: &str) -> Result<String, String> {
        lower_licenses(source, 73, true).map(Cow::into_owned)
    }

    // The lowered check is ordinary Luau once the precheck macro is a plain call.
    fn run(lowered: &str, environment: &str) -> String {
        execute(&format!("{environment}\nlocal function LUARIS_PRECHECK(check, expected) assert(check() == expected) end\n{lowered}\nreturn 'started'"), false)
    }

    const ROBLOX: &str = "local game = {GameId = 111, PlaceId = 222, CreatorId = 333, GetService = function() return {LocalPlayer = {UserId = 444}} end}\n\
local workspace = {GetServerTimeNow = function() return 1900000000 end}";

    #[test]
    fn sources_without_a_license_are_returned_untouched() {
        for source in ["return 1", "local LUARIS_LICENSE = function() end LUARIS_LICENSE({})", "print('LUARIS_LICENSE')"] {
            assert!(matches!(lower_licenses(source, 1, true), Ok(Cow::Borrowed(_))), "{source}");
        }
    }

    #[test]
    fn a_license_becomes_a_top_of_chunk_precheck_after_the_attribute_marker() {
        let lowered = lower("LUARIS_ATTRIBUTES(VM(ONYX))\nlocal game = nil\nLUARIS_LICENSE({ games = { 111, 0x70 }, expires = \"2031-01-01\" })\nreturn 1").unwrap();
        let attributes = lowered.find("LUARIS_ATTRIBUTES").unwrap();
        let check = lowered.find("LUARIS_PRECHECK").unwrap();
        assert!(attributes < check && check < lowered.find("local game").unwrap(), "{lowered}");
        assert!(!lowered.contains(MACRO) || lowered.matches(MACRO).count() == 1, "only the message keeps the name: {lowered}");
        assert!(lowered.contains("value==111 or value==112") && lowered.contains("now>=1924992000"), "{lowered}");
        // The same seed binds the same value; another seed binds another.
        assert_eq!(lowered, lower("LUARIS_ATTRIBUTES(VM(ONYX))\nlocal game = nil\nLUARIS_LICENSE({ games = { 111, 0x70 }, expires = \"2031-01-01\" })\nreturn 1").unwrap());
        assert_ne!(lowered, lower_licenses("LUARIS_ATTRIBUTES(VM(ONYX))\nlocal game = nil\nLUARIS_LICENSE({ games = { 111, 0x70 }, expires = \"2031-01-01\" })\nreturn 1", 74, true).unwrap());
    }

    #[test]
    fn licensed_hosts_start_and_every_mismatch_stops_with_its_reason() {
        let all = "LUARIS_LICENSE{ games = { 5, 111 }, places = { 222 }, creators = { 333 }, users = { 444 }, expires = 1900000001 }";
        assert_eq!(run(&lower(all).unwrap(), ROBLOX), run("", ROBLOX));
        for (license, reason) in [
            ("games = { 5 }", "experience is not licensed"),
            ("places = { 5 }", "place is not licensed"),
            ("creators = { 5 }", "creator is not licensed"),
            ("users = { 5 }", "account is not licensed"),
            ("expires = 1900000000", "build has expired"),
        ] {
            let lowered = lower(&format!("LUARIS_LICENSE({{ {license} }})")).unwrap();
            let outcome = execute(&format!("{ROBLOX}\nlocal function LUARIS_PRECHECK(check) return check() end\nlocal ok, message = pcall(function()\n{lowered}\nend)\nreturn ok, message"), false);
            assert!(outcome.contains("false") && outcome.contains(reason), "{license}: {outcome}");
        }
        // Without Roblox globals an experience lock denies and an expiry uses the local clock.
        let plain = execute(&format!("local function LUARIS_PRECHECK(check) return check() end\nlocal ok, message = pcall(function()\n{}\nend)\nreturn ok, message", lower("LUARIS_LICENSE({ games = { 1 } })").unwrap()), false);
        assert!(plain.contains("experience is not licensed"), "{plain}");
        assert_eq!(run(&lower("LUARIS_LICENSE({ expires = \"2190-01-01\" })").unwrap(), ""), run("", ""));
    }

    #[test]
    fn malformed_licenses_fail_the_build_with_a_usable_message() {
        for (source, expected) in [
            ("LUARIS_LICENSE()", "takes one table"),
            ("LUARIS_LICENSE({})", "at least one of"),
            ("LUARIS_LICENSE({ game = { 1 } })", "does not have a field named game"),
            ("LUARIS_LICENSE({ games = 1 })", "must be a list"),
            ("LUARIS_LICENSE({ games = { } })", "is empty"),
            ("LUARIS_LICENSE({ games = { 1.5 } })", "whole-number"),
            ("LUARIS_LICENSE({ games = { id } })", "whole-number"),
            ("LUARIS_LICENSE({ games = { 1 }, games = { 2 } })", "twice"),
            ("LUARIS_LICENSE({ expires = 5 })", "between 2020 and 2200"),
            ("LUARIS_LICENSE({ expires = \"2027-02-30\" })", "between 2020 and 2200"),
            ("local function f() LUARIS_LICENSE({ games = { 1 } }) end", "top level"),
            ("local ok = LUARIS_LICENSE({ games = { 1 } })", "top level"),
        ] {
            let error = lower(source).unwrap_err();
            assert!(error.contains(expected), "{source}: {error}");
        }
        let many = format!("LUARIS_LICENSE({{ users = {{ {} }} }})", vec!["7"; MAX_IDS + 1].join(","));
        assert!(lower(&many).unwrap_err().contains("at most"));
        assert!(lower_licenses("LUARIS_LICENSE({ games = { 1 } })", 1, false).unwrap_err().contains("VM stage"));
    }

    #[test]
    fn dates_are_the_first_second_of_the_utc_day() {
        assert_eq!(date("2020-01-01"), Some(1_577_836_800));
        assert_eq!(date("2024-02-29"), Some(1_709_164_800));
        assert_eq!(date("2027-01-31"), Some(1_801_353_600));
        for bad in ["2023-02-29", "2027-13-01", "2027-1-01", "27-01-01", "2027-01-01-01", "soon"] {
            assert_eq!(date(bad), None, "{bad}");
        }
    }
}
