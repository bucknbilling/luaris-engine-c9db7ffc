//! Per-function VM intensity carried through AST passes as signature trivia.
//! These profiles adjust existing VM knobs, never disable virtualization,
//! instruction integrity, state chaining, or the build's environment binding.
use full_moon::ast::{span::ContainedSpan, Ast, FunctionBody};
use full_moon::node::Node;
use full_moon::tokenizer::{Token, TokenReference, TokenType};

const PREFIX: &str = "!luaris:function:preset:";
const ROOT_PREFIX: &str = "!luaris:root:preset:";
const VM_PREFIX: &str = "!luaris:function:vm:";
const ROOT_VM_PREFIX: &str = "!luaris:root:vm:";
const ERRORS_PREFIX: &str = "!luaris:function:errors:";
const ROOT_ERRORS_PREFIX: &str = "!luaris:root:errors:";
const HOT_MARKER: &str = "!luaris:function:hot";

/// Routing hint recorded on the original source, before later passes hide
/// method names: this function runs repeatedly (loops, per-frame callbacks).
pub(crate) fn hot(body: &FunctionBody) -> bool {
    let (open, close) = body.parameters_parentheses().tokens();
    [open, close].into_iter().flat_map(|t| t.leading_trivia().chain(t.trailing_trivia()))
        .any(|t| matches!(t.token_type(), TokenType::MultiLineComment { comment, .. } if comment.as_str() == HOT_MARKER))
}

pub(crate) fn annotate_hot(body: FunctionBody) -> FunctionBody {
    if hot(&body) { return body; }
    let (open, close) = body.parameters_parentheses().tokens();
    let mut trailing = open.trailing_trivia().cloned().collect::<Vec<_>>();
    trailing.push(Token::new(TokenType::MultiLineComment { blocks: 0, comment: HOT_MARKER.into() }));
    let open = TokenReference::new(open.leading_trivia().cloned().collect(), open.token().clone(), trailing);
    let span = ContainedSpan::new(open, close.clone());
    body.with_parameters_parentheses(span)
}

pub(crate) fn error_handling(body: &FunctionBody) -> Option<bool> {
    let (open, close) = body.parameters_parentheses().tokens();
    [open, close].into_iter().flat_map(|t| t.leading_trivia().chain(t.trailing_trivia()))
        .find_map(|t| match t.token_type() {
            TokenType::MultiLineComment { comment, .. } => comment.strip_prefix(ERRORS_PREFIX).and_then(|v| v.parse().ok()),
            _ => None,
        })
}

pub(crate) fn root_error_handling(ast: &Ast) -> Option<bool> {
    let mut value = None;
    crate::scope::for_each_token(ast, |t| {
        if let TokenType::MultiLineComment { comment, .. } = t.token_type() {
            if value.is_none() { value = comment.strip_prefix(ROOT_ERRORS_PREFIX).and_then(|v| v.parse().ok()); }
        }
    });
    value
}

pub(crate) fn root_error_marker(value: bool) -> String { format!("--[[{ROOT_ERRORS_PREFIX}{value}]]\n") }

pub(crate) fn annotate_error_handling(body: FunctionBody, value: bool) -> FunctionBody {
    let (open, close) = body.parameters_parentheses().tokens();
    let mut trailing = open.trailing_trivia().filter(|t| !matches!(t.token_type(),TokenType::MultiLineComment{comment,..} if comment.starts_with(ERRORS_PREFIX))).cloned().collect::<Vec<_>>();
    trailing.push(Token::new(TokenType::MultiLineComment { blocks: 0, comment: format!("{ERRORS_PREFIX}{value}").into() }));
    let open = TokenReference::new(open.leading_trivia().cloned().collect(), open.token().clone(), trailing);
    let span = ContainedSpan::new(open, close.clone());
    body.with_parameters_parentheses(span)
}

/// Interpreter selection is independent of protection intensity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionVm {
    None,
    Opal,
    Onyx,
    Quartz,
    Mica,
    Garnet,
    Spinel,
    Iolite,
    Beryl,
}

impl FunctionVm {
    pub(crate) fn from_implementation(vm: crate::bytecode_vm::VmImplementation) -> Option<Self> {
        use crate::bytecode_vm::VmImplementation as V;
        Some(match vm {
            V::Opal=>Self::Opal,V::Onyx=>Self::Onyx,V::Quartz=>Self::Quartz,
            V::Mica=>Self::Mica,V::Garnet=>Self::Garnet,V::Spinel=>Self::Spinel,
            V::Iolite=>Self::Iolite,V::Beryl=>Self::Beryl,V::Mixed=>return None,
        })
    }
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "NONE" | "none" => Some(Self::None),
            "OPAL" | "opal" => Some(Self::Opal),
            "ONYX" | "onyx" => Some(Self::Onyx),
            "QUARTZ" | "quartz" => Some(Self::Quartz),
            "MICA" | "mica" => Some(Self::Mica),
            "GARNET" | "garnet" => Some(Self::Garnet),
            "SPINEL" | "spinel" => Some(Self::Spinel),
            "IOLITE" | "iolite" => Some(Self::Iolite),
            "BERYL" | "beryl" => Some(Self::Beryl),
            _ => None,
        }
    }
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Opal => "opal",
            Self::Onyx => "onyx",
            Self::Quartz => "quartz",
            Self::Mica => "mica",
            Self::Garnet => "garnet",
            Self::Spinel => "spinel",
            Self::Iolite => "iolite",
            Self::Beryl => "beryl",
        }
    }
    pub(crate) fn implementation(self) -> Option<crate::bytecode_vm::VmImplementation> {
        use crate::bytecode_vm::VmImplementation;
        match self {
            Self::None => None,
            Self::Opal => Some(VmImplementation::Opal),
            Self::Onyx => Some(VmImplementation::Onyx),
            Self::Quartz => Some(VmImplementation::Quartz),
            Self::Mica => Some(VmImplementation::Mica),
            Self::Garnet => Some(VmImplementation::Garnet),
            Self::Spinel => Some(VmImplementation::Spinel),
            Self::Iolite => Some(VmImplementation::Iolite),
            Self::Beryl => Some(VmImplementation::Beryl),
        }
    }
}

pub(crate) fn vm_from_body(body: &FunctionBody) -> Option<FunctionVm> {
    let (open, close) = body.parameters_parentheses().tokens();
    std::iter::once(open)
        .chain(body.parameters().tokens())
        .chain(std::iter::once(close))
        .flat_map(|token| token.leading_trivia().chain(token.trailing_trivia()))
        .find_map(|token| match token.token_type() {
            TokenType::MultiLineComment { comment, .. } => {
                comment.strip_prefix(VM_PREFIX).and_then(FunctionVm::parse)
            }
            _ => None,
        })
}

pub(crate) fn selected_vm(body: &FunctionBody) -> Option<FunctionVm> {
    vm_from_body(body)
        .or_else(|| (from_body(body) == Some(FunctionPreset::Onyx)).then_some(FunctionVm::Onyx))
}

pub(crate) fn root_vm(ast: &Ast) -> Option<FunctionVm> {
    let mut selected = None;
    crate::scope::for_each_token(ast, |token| {
        if selected.is_none() {
            if let TokenType::MultiLineComment { comment, .. } = token.token_type() {
                selected = comment
                    .strip_prefix(ROOT_VM_PREFIX)
                    .and_then(FunctionVm::parse);
            }
        }
    });
    selected
}

pub(crate) fn root_vm_marker(vm: FunctionVm) -> String {
    format!("--[[{ROOT_VM_PREFIX}{}]]\n", vm.name())
}

pub(crate) fn annotate_vm(body: FunctionBody, vm: FunctionVm) -> FunctionBody {
    let (open, close) = body.parameters_parentheses().tokens();
    let mut trivia=open.trailing_trivia().filter(|token| !matches!(token.token_type(),TokenType::MultiLineComment{comment,..} if comment.starts_with(VM_PREFIX))).cloned().collect::<Vec<_>>();
    trivia.insert(
        0,
        Token::new(TokenType::MultiLineComment {
            blocks: 0,
            comment: format!("{VM_PREFIX}{}", vm.name()).into(),
        }),
    );
    let open = TokenReference::new(
        open.leading_trivia().cloned().collect(),
        open.token().clone(),
        trivia,
    );
    let span = ContainedSpan::new(open, close.clone());
    body.with_parameters_parentheses(span)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FunctionPreset {
    Fast,
    Balanced,
    Secure,
    /// The `VM(ONYX)` selection: a security-maximizing profile of the build VM.
    /// It keeps every default protection and additionally forces instruction
    /// integrity, anti-emulation, the widest dispatch, the most decoys and
    /// decoy poisoning, trading throughput for resistance.
    Onyx,
}

impl FunctionPreset {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "FAST" | "fast" => Some(Self::Fast),
            "BALANCED" | "balanced" => Some(Self::Balanced),
            "SECURE" | "secure" => Some(Self::Secure),
            "ONYX" | "onyx" => Some(Self::Onyx),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Balanced => "balanced",
            Self::Secure => "secure",
            Self::Onyx => "onyx",
        }
    }
    fn decoys(self, base: u8) -> u8 {
        match self {
            Self::Fast => 0,
            Self::Balanced => 9,
            Self::Secure => base.max(32),
            Self::Onyx => base.max(48),
        }
    }
    pub(crate) fn bytecode(
        self,
        base: &crate::bytecode_vm::BytecodeVmConfig,
    ) -> crate::bytecode_vm::BytecodeVmConfig {
        let mut config = base.clone();
        config.decoy_block_count = self.decoys(base.decoy_block_count);
        config.poison_decoys = matches!(self, Self::Secure | Self::Onyx);
        config.sparse_upvalues = !matches!(self, Self::Fast);
        if matches!(self, Self::Onyx) {
            config.instruction_integrity = true;
            config.anti_emulation = true;
            config.state_chaining = true;
            config.dispatch_lanes = 4;
        }
        config
    }
    pub(crate) fn fallback(
        self,
        base: &crate::vmify::VmFallbackConfig,
    ) -> crate::vmify::VmFallbackConfig {
        let mut config = base.clone();
        config.decoy_block_count = self.decoys(base.decoy_block_count);
        config.poison_decoys = matches!(self, Self::Secure | Self::Onyx);
        if let Some(shared) = &mut config.shared_executor {
            shared.apply_function_preset(self);
        }
        config
    }
}

fn token_preset(token: &Token) -> Option<FunctionPreset> {
    match token.token_type() {
        TokenType::MultiLineComment { comment, .. } => {
            FunctionPreset::parse(comment.strip_prefix(PREFIX)?)
        }
        _ => None,
    }
}

pub(crate) fn from_body(body: &FunctionBody) -> Option<FunctionPreset> {
    let (open, close) = body.parameters_parentheses().tokens();
    std::iter::once(open)
        .chain(body.parameters().tokens())
        .chain(std::iter::once(close))
        .flat_map(|token| token.leading_trivia().chain(token.trailing_trivia()))
        .find_map(token_preset)
}

pub(crate) fn root(ast: &Ast) -> Option<FunctionPreset> {
    let mut preset = None;
    crate::scope::for_each_token(ast, |token| {
        if preset.is_none() {
            if let TokenType::MultiLineComment { comment, .. } = token.token_type() {
                preset = comment
                    .strip_prefix(ROOT_PREFIX)
                    .and_then(FunctionPreset::parse);
            }
        }
    });
    preset
}

pub(crate) fn root_marker(preset: FunctionPreset) -> String {
    format!("--[[{ROOT_PREFIX}{}]]\n", preset.name())
}

pub(crate) fn annotate(body: FunctionBody, preset: FunctionPreset) -> FunctionBody {
    let (open, close) = body.parameters_parentheses().tokens();
    let mut trailing = open
        .trailing_trivia()
        .filter(|token| token_preset(token).is_none())
        .cloned()
        .collect::<Vec<_>>();
    trailing.insert(
        0,
        Token::new(TokenType::MultiLineComment {
            blocks: 0,
            comment: format!("{PREFIX}{}", preset.name()).into(),
        }),
    );
    let open = TokenReference::new(
        open.leading_trivia().cloned().collect(),
        open.token().clone(),
        trailing,
    );
    let span = ContainedSpan::new(open, close.clone());
    body.with_parameters_parentheses(span)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_retain_build_integrity_and_environment_binding() {
        let base = crate::bytecode_vm::BytecodeVmConfig {
            anti_emulation: true,
            instruction_integrity: true,
            poison_decoys: true,
            decoy_block_count: 48,
            loader_key: Some(std::sync::Arc::new(crate::loader_guard::LoaderKey {
                protected_source: "return 1".to_owned(),
                expected: 1,
            })),
            ..Default::default()
        };
        for preset in [
            FunctionPreset::Fast,
            FunctionPreset::Balanced,
            FunctionPreset::Secure,
        ] {
            let config = preset.bytecode(&base);
            assert!(config.anti_emulation && config.instruction_integrity && config.state_chaining);
            assert_eq!(config.dispatch_lanes, base.dispatch_lanes);
            assert_eq!(config.loader_key, base.loader_key);
            assert!(config.validate().is_ok());
        }
        assert_eq!(FunctionPreset::Fast.bytecode(&base).decoy_block_count, 0);
        assert_eq!(
            FunctionPreset::Balanced.bytecode(&base).decoy_block_count,
            9
        );
        assert_eq!(FunctionPreset::Secure.bytecode(&base).decoy_block_count, 48);
    }

    #[test]
    fn onyx_maximizes_security_and_stays_valid() {
        let onyx = FunctionPreset::Onyx.bytecode(&crate::bytecode_vm::BytecodeVmConfig::default());
        assert!(onyx.instruction_integrity && onyx.anti_emulation && onyx.state_chaining);
        assert!(onyx.poison_decoys);
        assert_eq!(onyx.dispatch_lanes, 4);
        assert!(onyx.decoy_block_count >= 48);
        assert!(onyx.validate().is_ok());
        assert_eq!(FunctionPreset::parse("ONYX"), Some(FunctionPreset::Onyx));
    }
}
