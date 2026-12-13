//! The expressions a breakpoint's rule is written in: its condition, and
//! what it notes at each arrival.
//!
//! An expression is read once, when the breakpoint is set, so that a
//! mistake in it is told then and not at some later arrival. Working it
//! out against a stopped thread can after that only fail over the
//! thread's memory.
//!
//! What can be written:
//!
//! ```text
//! x0, w0, sp, pc, rdi, r0 ...   a register, by the name the thread's kind has
//! arg0 arg1 ...                 a function's arguments, at its first instruction
//! ret                           what a function has returned, just after it did
//! caller                        where a function returns to, at its first instruction
//! tid                           the thread
//! 42  0x2a                      numbers
//! [x0 + 8]  ptr[x0 + 8]         the pointer stored at an address
//! u8[..] u16[..] u32[..] u64[..] i8[..] i16[..] i32[..] i64[..]
//!                               memory of that size, signed for the i ones
//! u32(x0)  i32(x0) ...          a number cut to that size
//! str(x1)  wstr(x1)             the text at an address, to its zero; wstr is UTF-16
//! "text"                        a text, to compare one with
//! * / %  + -  << >>  &  ^  |    arithmetic, on 64 bits
//! == != < <= > >=               comparison, of numbers as signed ones
//! contains startswith endswith  comparison of texts, besides == and !=
//! !  &&  ||                     not, and, or
//! ```

use crate::regs;

/// The longest text read out of the target for `str` and `wstr`, in bytes.
const TEXT_BYTES: usize = 256;

/// How deep an expression may nest.
const DEPTH: u32 = 48;

/// The most arguments `arg` can name.
const ARGUMENTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Number(u64),
    /// A text read from the target, and where it was read from. A text
    /// written in the expression itself is from nowhere, which is zero.
    Text {
        addr: u64,
        text: String,
    },
}

/// The stopped thread an expression is worked out against.
pub struct Scene<'a> {
    pub raw: &'a [u64; regs::WORDS],
    pub tid: i32,
    /// Reads the target's memory at an address and gives how many of the
    /// bytes asked for could be read.
    pub read: &'a dyn Fn(u64, &mut [u8]) -> usize,
}

/// An expression that has been read and can be worked out.
#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    node: Node,
    text: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum TextOp {
    Eq,
    Ne,
    Contains,
    Starts,
    Ends,
}

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Number(u64),
    Literal(String),
    /// A word of the thread's registers.
    Reg(usize),
    Tid,
    /// Memory at an address: so many bytes, taken as signed or not.
    Load(Box<Node>, u8, bool),
    /// A number cut to so many bytes, taken as signed or not.
    Cast(Box<Node>, u8, bool),
    Str(Box<Node>),
    WideStr(Box<Node>),
    Not(Box<Node>),
    Neg(Box<Node>),
    Flip(Box<Node>),
    Both(Box<Node>, Box<Node>),
    Either(Box<Node>, Box<Node>),
    Op(Op, Box<Node>, Box<Node>),
    Texts(TextOp, Box<Node>, Box<Node>),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Number(u64),
    Text(String),
    Name(String),
    Sign(&'static str),
}

/// The signs, those of two characters before the ones they begin with.
const SIGNS: [&str; 24] = [
    "||", "&&", "==", "!=", "<=", ">=", "<<", ">>", "<", ">", "+", "-", "*", "/", "%", "&", "|",
    "^", "!", "~", "(", ")", "[", "]",
];

fn tokens(source: &str) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    let mut rest = source;
    loop {
        rest = rest.trim_start();
        let Some(first) = rest.chars().next() else {
            return Ok(out);
        };
        if first.is_ascii_digit() {
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric())
                .unwrap_or(rest.len());
            let word = &rest[..end];
            let number = match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
                Some(digits) => u64::from_str_radix(digits, 16),
                None => word.parse(),
            };
            out.push(Token::Number(
                number.map_err(|_| format!("{word} is not a number"))?,
            ));
            rest = &rest[end..];
        } else if first.is_ascii_alphabetic() || first == '_' {
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            out.push(Token::Name(rest[..end].to_string()));
            rest = &rest[end..];
        } else if first == '"' {
            let mut text = String::new();
            let mut chars = rest[1..].char_indices();
            let end = loop {
                match chars.next() {
                    None => return Err("a text is missing the \" that ends it".into()),
                    Some((at, '"')) => break at,
                    Some((_, '\\')) => match chars.next() {
                        Some((_, 'n')) => text.push('\n'),
                        Some((_, 't')) => text.push('\t'),
                        Some((_, '0')) => text.push('\0'),
                        Some((_, c @ ('"' | '\\'))) => text.push(c),
                        _ => return Err("after \\ in a text comes n, t, 0, \" or \\".into()),
                    },
                    Some((_, c)) => text.push(c),
                }
            };
            out.push(Token::Text(text));
            rest = &rest[end + 2..];
        } else {
            let sign = SIGNS
                .iter()
                .find(|sign| rest.starts_with(**sign))
                .ok_or_else(|| match first {
                    '=' => "a single = has no meaning here; == compares".to_string(),
                    _ => format!("{first} has no meaning here"),
                })?;
            out.push(Token::Sign(sign));
            rest = &rest[sign.len()..];
        }
    }
}

/// The registers a function's first arguments arrive in, the one its
/// result is returned in, and how far above the stack pointer the first
/// argument beyond those lies when the function is entered.
struct Convention {
    arguments: &'static [&'static str],
    result: &'static str,
    on_stack_from: u64,
}

#[cfg(target_arch = "aarch64")]
const NATIVE: Convention = Convention {
    arguments: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
    result: "x0",
    on_stack_from: 0,
};

// The call has left the address to return to on the stack.
#[cfg(target_arch = "x86_64")]
const NATIVE: Convention = Convention {
    arguments: &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
    result: "rax",
    on_stack_from: 8,
};

const NARROW: Convention = Convention {
    arguments: &["r0", "r1", "r2", "r3"],
    result: "r0",
    on_stack_from: 0,
};

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    /// The thread is one of a 32-bit ARM process.
    narrow: bool,
    depth: u32,
}

type Parsed = Result<(Node, bool), String>;

fn boxed(node: Node) -> Box<Node> {
    Box::new(node)
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn sign(&mut self, sign: &str) -> bool {
        let found = matches!(self.peek(), Some(Token::Sign(s)) if *s == sign);
        self.at += found as usize;
        found
    }

    fn expect(&mut self, sign: &str) -> Result<(), String> {
        if self.sign(sign) {
            Ok(())
        } else {
            Err(format!("{sign} is missing"))
        }
    }

    fn word(&self) -> u8 {
        if self.narrow {
            4
        } else {
            8
        }
    }

    /// A part that has to be a number.
    fn number(&self, part: Parsed, what: &str) -> Result<Node, String> {
        match part? {
            (node, false) => Ok(node),
            (_, true) => Err(format!("{what} takes a number, not a text")),
        }
    }

    fn either(&mut self) -> Parsed {
        self.depth += 1;
        if self.depth > DEPTH {
            return Err("the expression is nested too deeply".into());
        }
        let mut left = self.both()?;
        while self.sign("||") {
            let right = self.both();
            left = (
                Node::Either(
                    boxed(self.number(Ok(left), "||")?),
                    boxed(self.number(right, "||")?),
                ),
                false,
            );
        }
        self.depth -= 1;
        Ok(left)
    }

    fn both(&mut self) -> Parsed {
        let mut left = self.compared()?;
        while self.sign("&&") {
            let right = self.compared();
            left = (
                Node::Both(
                    boxed(self.number(Ok(left), "&&")?),
                    boxed(self.number(right, "&&")?),
                ),
                false,
            );
        }
        Ok(left)
    }

    fn compared(&mut self) -> Parsed {
        let left = self.binary(0)?;
        const NUMBERS: [(&str, Op, Option<TextOp>); 6] = [
            ("==", Op::Eq, Some(TextOp::Eq)),
            ("!=", Op::Ne, Some(TextOp::Ne)),
            ("<=", Op::Le, None),
            (">=", Op::Ge, None),
            ("<", Op::Lt, None),
            (">", Op::Gt, None),
        ];
        const TEXTS: [(&str, TextOp); 3] = [
            ("contains", TextOp::Contains),
            ("startswith", TextOp::Starts),
            ("endswith", TextOp::Ends),
        ];
        for (sign, op, of_texts) in NUMBERS {
            if !self.sign(sign) {
                continue;
            }
            let right = self.binary(0)?;
            return match (left, right, of_texts) {
                ((left, false), (right, false), _) => {
                    Ok((Node::Op(op, boxed(left), boxed(right)), false))
                }
                ((left, true), (right, true), Some(op)) => {
                    Ok((Node::Texts(op, boxed(left), boxed(right)), false))
                }
                ((_, true), (_, true), None) => Err(format!(
                    "texts are compared with ==, !=, contains, startswith and endswith, not {sign}"
                )),
                _ => Err(format!(
                    "{sign} compares two numbers or two texts, not one with the other; \
                     str(...) reads the text at an address"
                )),
            };
        }
        let word = match self.peek() {
            Some(Token::Name(name)) => TEXTS.iter().find(|(word, _)| word == name).copied(),
            _ => None,
        };
        if let Some((word, op)) = word {
            self.at += 1;
            let right = self.binary(0)?;
            return match (left, right) {
                ((left, true), (right, true)) => {
                    Ok((Node::Texts(op, boxed(left), boxed(right)), false))
                }
                _ => Err(format!(
                    "{word} takes a text on either side, as in str(arg0) {word} \"name\""
                )),
            };
        }
        Ok(left)
    }

    fn binary(&mut self, level: usize) -> Parsed {
        const LEVELS: [&[(&str, Op)]; 6] = [
            &[("|", Op::Or)],
            &[("^", Op::Xor)],
            &[("&", Op::And)],
            &[("<<", Op::Shl), (">>", Op::Shr)],
            &[("+", Op::Add), ("-", Op::Sub)],
            &[("*", Op::Mul), ("/", Op::Div), ("%", Op::Rem)],
        ];
        let Some(signs) = LEVELS.get(level) else {
            return self.unary();
        };
        let mut left = self.binary(level + 1)?;
        loop {
            let Some(&(sign, op)) = signs.iter().find(|(sign, _)| {
                // `|` and `&` are not the first half of `||` and `&&`.
                matches!(self.peek(), Some(Token::Sign(s)) if s == sign)
            }) else {
                return Ok(left);
            };
            self.at += 1;
            let right = self.binary(level + 1);
            left = (
                Node::Op(
                    op,
                    boxed(self.number(Ok(left), sign)?),
                    boxed(self.number(right, sign)?),
                ),
                false,
            );
        }
    }

    fn unary(&mut self) -> Parsed {
        for (sign, make) in [
            ("!", Node::Not as fn(Box<Node>) -> Node),
            ("-", Node::Neg),
            ("~", Node::Flip),
        ] {
            if self.sign(sign) {
                self.depth += 1;
                if self.depth > DEPTH {
                    return Err("the expression is nested too deeply".into());
                }
                let of = self.unary();
                self.depth -= 1;
                return Ok((make(boxed(self.number(of, sign)?)), false));
            }
        }
        self.primary()
    }

    fn primary(&mut self) -> Parsed {
        let token = self.peek().cloned();
        self.at += 1;
        match token {
            None => Err("the expression ends where something is still to come".into()),
            Some(Token::Number(n)) => Ok((Node::Number(n), false)),
            Some(Token::Text(text)) => Ok((Node::Literal(text), true)),
            Some(Token::Sign("(")) => {
                let inner = self.either()?;
                self.expect(")")?;
                Ok(inner)
            }
            Some(Token::Sign("[")) => {
                let addr = self.either();
                let addr = self.number(addr, "an address")?;
                self.expect("]")?;
                Ok((Node::Load(boxed(addr), self.word(), false), false))
            }
            Some(Token::Sign(sign)) => Err(format!("{sign} is not where it can be")),
            Some(Token::Name(name)) => self.named(&name),
        }
    }

    /// The size and signedness a name such as `u32` or `i8` stands for.
    fn sized(&self, name: &str) -> Option<(u8, bool)> {
        Some(match name {
            "u8" => (1, false),
            "u16" => (2, false),
            "u32" => (4, false),
            "u64" => (8, false),
            "i8" => (1, true),
            "i16" => (2, true),
            "i32" => (4, true),
            "i64" => (8, true),
            "ptr" => (self.word(), false),
            _ => return None,
        })
    }

    fn named(&mut self, name: &str) -> Parsed {
        if self.sign("(") {
            let of = self.either();
            let of = self.number(of, name)?;
            self.expect(")")?;
            return match (name, self.sized(name)) {
                ("str", _) => Ok((Node::Str(boxed(of)), true)),
                ("wstr", _) => Ok((Node::WideStr(boxed(of)), true)),
                (_, Some((size, signed))) if name != "ptr" => {
                    Ok((Node::Cast(boxed(of), size, signed), false))
                }
                _ => Err(format!(
                    "{name}(...) is not known; there are str, wstr, and u8 to u64 and i8 to i64"
                )),
            };
        }
        if self.sign("[") {
            let addr = self.either();
            let addr = self.number(addr, "an address")?;
            self.expect("]")?;
            return match self.sized(name) {
                Some((size, signed)) => Ok((Node::Load(boxed(addr), size, signed), false)),
                None => Err(format!(
                    "{name}[...] is not known; memory is read with [...], ptr[...], \
                     u8[...] to u64[...] and i8[...] to i64[...]"
                )),
            };
        }
        self.value(name)
            .map(|node| (node, false))
            .ok_or_else(|| self.unknown(name))
    }

    fn register(&self, name: &str) -> Option<usize> {
        if self.narrow {
            return regs::narrow::index(name);
        }
        regs::index(name).or(match name {
            "pc" => Some(regs::PC),
            "sp" => Some(regs::SP),
            "lr" if cfg!(target_arch = "aarch64") => regs::index("x30"),
            "fp" if cfg!(target_arch = "aarch64") => regs::index("x29"),
            _ => None,
        })
    }

    /// What a name that stands by itself is: a register, or one of the
    /// names that mean the same thing on every kind of thread.
    fn value(&self, name: &str) -> Option<Node> {
        if let Some(index) = self.register(name) {
            return Some(Node::Reg(index));
        }
        let convention = if self.narrow { &NARROW } else { &NATIVE };
        let on_stack = |above: u64| {
            let addr = Node::Op(
                Op::Add,
                boxed(Node::Reg(regs::SP)),
                boxed(Node::Number(above)),
            );
            Node::Load(boxed(addr), self.word(), false)
        };
        if let Some(nth) = name.strip_prefix("arg") {
            // Not `arg01`, nor `arg+1`.
            let nth: usize = nth
                .parse()
                .ok()
                .filter(|n: &usize| n.to_string() == nth && *n < ARGUMENTS)?;
            return Some(match convention.arguments.get(nth) {
                Some(register) => Node::Reg(self.register(register)?),
                None => {
                    let beyond = (nth - convention.arguments.len()) as u64;
                    on_stack(convention.on_stack_from + beyond * self.word() as u64)
                }
            });
        }
        // The lower half of a 64-bit ARM register.
        if let Some(nth) = name.strip_prefix('w') {
            if !self.narrow && cfg!(target_arch = "aarch64") {
                let index = regs::index(&format!("x{nth}"))?;
                return Some(Node::Cast(boxed(Node::Reg(index)), 4, false));
            }
        }
        match name {
            "tid" => Some(Node::Tid),
            "ret" => Some(Node::Reg(self.register(convention.result)?)),
            "caller" if self.narrow => {
                // Without the bit that says the caller is Thumb code.
                let lr = Node::Reg(regs::narrow::LR);
                Some(Node::Op(Op::And, boxed(lr), boxed(Node::Number(!1))))
            }
            "caller" if cfg!(target_arch = "aarch64") => Some(Node::Reg(regs::index("x30")?)),
            "caller" => Some(on_stack(0)),
            _ => None,
        }
    }

    fn unknown(&self, name: &str) -> String {
        let registers = if self.narrow {
            "r0 to r12, sp, lr, pc and cpsr"
        } else if cfg!(target_arch = "aarch64") {
            "x0 to x30 (w0 to w30 for their lower halves), sp, pc and pstate"
        } else {
            "rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8 to r15 and rip"
        };
        format!(
            "{name} is not known here. The registers are {registers}; besides them there are \
             arg0, arg1 and so on, ret, caller and tid"
        )
    }
}

impl Expr {
    /// Reads `source`, for a thread of a 32-bit ARM process if `narrow`.
    /// The error says what is wrong with it, for whoever wrote it.
    pub fn parse(source: &str, narrow: bool) -> Result<Expr, String> {
        let mut parser = Parser {
            tokens: tokens(source)?,
            at: 0,
            narrow,
            depth: 0,
        };
        if parser.tokens.is_empty() {
            return Err("the expression is empty".into());
        }
        let (node, text) = parser.either()?;
        match parser.peek() {
            None => Ok(Expr { node, text }),
            Some(Token::Sign(sign)) => Err(format!("{sign} is not where it can be")),
            Some(Token::Name(name)) => Err(format!("{name} is not where it can be")),
            Some(Token::Number(n)) => Err(format!("{n} is not where it can be")),
            Some(Token::Text(text)) => Err(format!("\"{text}\" is not where it can be")),
        }
    }

    /// Whether it comes to a text and not to a number.
    pub fn is_text(&self) -> bool {
        self.text
    }

    pub fn eval(&self, scene: &Scene) -> Result<Value, String> {
        eval(&self.node, scene)
    }

    /// Whether, taken as a condition, it holds: it does when it comes to
    /// any number but zero.
    pub fn holds(&self, scene: &Scene) -> Result<bool, String> {
        Ok(number(&self.node, scene)? != 0)
    }
}

/// A change a hook makes to a register, written `register = value`: as in
/// `arg1 = 0`, `x0 = arg0 + 8` or, where a call returns, `ret = 1`.
#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    /// The word of the registers written.
    register: usize,
    value: Expr,
    narrow: bool,
}

impl Assignment {
    /// Reads `source` as [`Expr::parse`] reads an expression; the error
    /// says what is wrong with it.
    pub fn parse(source: &str, narrow: bool) -> Result<Assignment, String> {
        let bytes = source.as_bytes();
        // The first `=` that is not part of `==`, `!=`, `<=` or `>=`.
        let at = (0..bytes.len())
            .find(|&i| {
                bytes[i] == b'='
                    && bytes.get(i + 1) != Some(&b'=')
                    && !(i > 0 && matches!(bytes[i - 1], b'=' | b'!' | b'<' | b'>'))
            })
            .ok_or_else(|| {
                "it sets nothing: write it as register = value, as in arg1 = 0".to_string()
            })?;
        let name = source[..at].trim();
        let parser = Parser {
            tokens: Vec::new(),
            at: 0,
            narrow,
            depth: 0,
        };
        let register = match parser.value(name) {
            Some(Node::Reg(register)) => register,
            Some(_) if name.starts_with("arg") => {
                return Err(format!(
                    "{name} is passed on the stack, not in a register; set the memory it is \
                     in instead"
                ))
            }
            _ if name.is_empty() => {
                return Err("nothing stands before the =: write the register to set".into())
            }
            _ => {
                return Err(format!(
                    "{name} cannot be set: only a whole register can, by its name, or as arg0, \
                     arg1 and so on, or ret"
                ))
            }
        };
        let value = Expr::parse(&source[at + 1..], narrow)?;
        if value.is_text() {
            return Err(format!(
                "{name} is set to a number, and the value is a text"
            ));
        }
        Ok(Assignment {
            register,
            value,
            narrow,
        })
    }

    /// The word of the registers to write, and what to write there,
    /// worked out against `scene`.
    pub fn work_out(&self, scene: &Scene) -> Result<(usize, u64), String> {
        let value = number(&self.value.node, scene)?;
        // A 32-bit thread's registers hold 32 bits.
        let value = if self.narrow {
            value & 0xffff_ffff
        } else {
            value
        };
        Ok((self.register, value))
    }
}

fn number(node: &Node, scene: &Scene) -> Result<u64, String> {
    match eval(node, scene)? {
        Value::Number(n) => Ok(n),
        Value::Text { .. } => Err("a text stands where a number is needed".into()),
    }
}

fn text(node: &Node, scene: &Scene) -> Result<String, String> {
    match eval(node, scene)? {
        Value::Text { text, .. } => Ok(text),
        Value::Number(_) => Err("a number stands where a text is needed".into()),
    }
}

/// `size` bytes of the target's memory at `addr`, as a number.
fn load(scene: &Scene, addr: u64, size: u8, signed: bool) -> Result<u64, String> {
    let mut bytes = [0u8; 8];
    let wanted = &mut bytes[..size as usize];
    if (scene.read)(addr, wanted) != wanted.len() {
        return Err(format!("cannot read memory at {addr:#x}"));
    }
    Ok(cut(u64::from_le_bytes(bytes), size, signed))
}

/// The lowest `size` bytes of `value`, with the sign carried up if `signed`.
fn cut(value: u64, size: u8, signed: bool) -> u64 {
    let shift = 64 - 8 * size as u32;
    if signed {
        (((value << shift) as i64) >> shift) as u64
    } else {
        (value << shift) >> shift
    }
}

fn read_text(scene: &Scene, addr: u64, wide: bool) -> Result<String, String> {
    let mut bytes = [0u8; TEXT_BYTES];
    let got = (scene.read)(addr, &mut bytes);
    if got == 0 {
        return Err(format!("cannot read a text at {addr:#x}"));
    }
    let bytes = &bytes[..got];
    if wide {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn eval(node: &Node, scene: &Scene) -> Result<Value, String> {
    let yes = |holds: bool| Ok(Value::Number(holds as u64));
    match node {
        Node::Number(n) => Ok(Value::Number(*n)),
        Node::Literal(text) => Ok(Value::Text {
            addr: 0,
            text: text.clone(),
        }),
        Node::Reg(index) => Ok(Value::Number(scene.raw[*index])),
        Node::Tid => Ok(Value::Number(scene.tid as u64)),
        Node::Load(addr, size, signed) => {
            let addr = number(addr, scene)?;
            load(scene, addr, *size, *signed).map(Value::Number)
        }
        Node::Cast(of, size, signed) => Ok(Value::Number(cut(number(of, scene)?, *size, *signed))),
        Node::Str(addr) | Node::WideStr(addr) => {
            let addr = number(addr, scene)?;
            let text = read_text(scene, addr, matches!(node, Node::WideStr(_)))?;
            Ok(Value::Text { addr, text })
        }
        Node::Not(of) => yes(number(of, scene)? == 0),
        Node::Neg(of) => Ok(Value::Number(number(of, scene)?.wrapping_neg())),
        Node::Flip(of) => Ok(Value::Number(!number(of, scene)?)),
        // What decides the outcome on the left is all that is worked out:
        // `x0 != 0 && str(x0) == "..."` reads no text at nothing.
        Node::Both(left, right) => yes(number(left, scene)? != 0 && number(right, scene)? != 0),
        Node::Either(left, right) => yes(number(left, scene)? != 0 || number(right, scene)? != 0),
        Node::Op(op, left, right) => {
            let (a, b) = (number(left, scene)?, number(right, scene)?);
            let (sa, sb) = (a as i64, b as i64);
            Ok(Value::Number(match op {
                Op::Add => a.wrapping_add(b),
                Op::Sub => a.wrapping_sub(b),
                Op::Mul => a.wrapping_mul(b),
                Op::Div => a.checked_div(b).ok_or("division by zero")?,
                Op::Rem => a.checked_rem(b).ok_or("division by zero")?,
                Op::And => a & b,
                Op::Or => a | b,
                Op::Xor => a ^ b,
                Op::Shl => u32::try_from(b)
                    .ok()
                    .and_then(|by| a.checked_shl(by))
                    .unwrap_or(0),
                Op::Shr => u32::try_from(b)
                    .ok()
                    .and_then(|by| a.checked_shr(by))
                    .unwrap_or(0),
                Op::Eq => (a == b) as u64,
                Op::Ne => (a != b) as u64,
                Op::Lt => (sa < sb) as u64,
                Op::Le => (sa <= sb) as u64,
                Op::Gt => (sa > sb) as u64,
                Op::Ge => (sa >= sb) as u64,
            }))
        }
        Node::Texts(op, left, right) => {
            let (a, b) = (text(left, scene)?, text(right, scene)?);
            yes(match op {
                TextOp::Eq => a == b,
                TextOp::Ne => a != b,
                TextOp::Contains => a.contains(&b),
                TextOp::Starts => a.starts_with(&b),
                TextOp::Ends => a.ends_with(&b),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Memory for the tests: what is at `base`, and nothing anywhere else.
    fn memory(base: u64, held: &[u8]) -> impl Fn(u64, &mut [u8]) -> usize + '_ {
        move |addr, buf| {
            let Some(from) = addr.checked_sub(base).map(|from| from as usize) else {
                return 0;
            };
            let there = held.get(from..).unwrap_or(&[]);
            let n = there.len().min(buf.len());
            buf[..n].copy_from_slice(&there[..n]);
            n
        }
    }

    fn worked_out(source: &str, narrow: bool, raw: &[u64; regs::WORDS], held: &[u8]) -> Value {
        let read = memory(0x1000, held);
        let scene = Scene {
            raw,
            tid: 77,
            read: &read,
        };
        Expr::parse(source, narrow)
            .unwrap_or_else(|e| panic!("{source}: {e}"))
            .eval(&scene)
            .unwrap_or_else(|e| panic!("{source}: {e}"))
    }

    fn number_of(source: &str) -> u64 {
        match worked_out(source, false, &[0; regs::WORDS], &[]) {
            Value::Number(n) => n,
            other => panic!("{source} came to {other:?}"),
        }
    }

    #[test]
    fn arithmetic_binds_as_it_is_expected_to() {
        assert_eq!(number_of("1 + 2 * 3"), 7);
        assert_eq!(number_of("(1 + 2) * 3"), 9);
        assert_eq!(number_of("0x10 >> 2 | 1"), 5);
        assert_eq!(number_of("7 & 3 == 3"), 1);
        assert_eq!(number_of("1 << 4 + 1"), 32);
        assert_eq!(number_of("10 % 4 + 10 / 4"), 4);
        assert_eq!(number_of("-1 < 0"), 1);
        assert_eq!(number_of("0 - 1 == 0xffffffffffffffff"), 1);
        assert_eq!(number_of("~0 == -1"), 1);
        assert_eq!(number_of("!5"), 0);
        assert_eq!(number_of("!0 && 2"), 1);
        assert_eq!(number_of("0 || 0"), 0);
        assert_eq!(number_of("1 << 64"), 0);
        assert_eq!(number_of("i8(0xff) == -1 && u8(0x1ff) == 0xff"), 1);
        assert_eq!(number_of("i32(0x80000000) < 0 && u32(0x80000000) > 0"), 1);
        assert_eq!(number_of("\"abc\" contains \"b\" && \"abc\" != \"abd\""), 1);
        assert_eq!(number_of("\"a\\\"b\" endswith \"\\\"b\""), 1);
    }

    #[test]
    fn registers_arguments_and_memory_are_read_from_the_thread() {
        let mut raw = [0u64; regs::WORDS];
        raw[regs::PC] = 0x4000;
        raw[regs::SP] = 0x1000;
        let first = regs::index(NATIVE.arguments[0]).unwrap();
        let second = regs::index(NATIVE.arguments[1]).unwrap();
        raw[first] = 0x1010;
        raw[second] = 5;
        let mut held = vec![0u8; 0x40];
        // The stack: where the function returns to on x86, then an
        // argument that did not fit the registers.
        held[..8].copy_from_slice(&0x5000u64.to_le_bytes());
        held[8..16].copy_from_slice(&0x77u64.to_le_bytes());
        held[0x10..0x18].copy_from_slice(b"license\0");
        held[0x20..0x24].copy_from_slice(&(-2i32).to_le_bytes());
        let get = |source: &str| worked_out(source, false, &raw, &held);

        assert_eq!(get("pc"), Value::Number(0x4000));
        assert_eq!(get("sp + 8"), Value::Number(0x1008));
        assert_eq!(get("arg0"), Value::Number(0x1010));
        assert_eq!(get("arg1 * 2"), Value::Number(10));
        assert_eq!(get("tid"), Value::Number(77));
        assert_eq!(
            get("str(arg0)"),
            Value::Text {
                addr: 0x1010,
                text: "license".into()
            }
        );
        assert_eq!(get("str(arg0) contains \"cens\""), Value::Number(1));
        assert_eq!(
            get("str(arg0) startswith \"lic\" && arg1 == 5"),
            Value::Number(1)
        );
        assert_eq!(get("str(arg0) == \"licence\""), Value::Number(0));
        assert_eq!(get("u8[arg0]"), Value::Number(b'l' as u64));
        assert_eq!(get("u16[arg0 + 1]"), Value::Number(0x6369));
        assert_eq!(get("i32[0x1020]"), Value::Number(-2i64 as u64));
        assert_eq!(get("u32[0x1020]"), Value::Number(0xffff_fffe));
        assert_eq!(get("i32[0x1020] < 0"), Value::Number(1));
        assert_eq!(get("[sp]"), Value::Number(0x5000));
        assert_eq!(get("ptr[sp] == u64[sp]"), Value::Number(1));
        // The first argument beyond the registers is the first thing on
        // the stack that is not the way back.
        let beyond = format!("arg{}", NATIVE.arguments.len());
        let at = 0x1000 + NATIVE.on_stack_from;
        assert_eq!(get(&beyond), get(&format!("[{at:#x}]")));
        if cfg!(target_arch = "x86_64") {
            assert_eq!(get("caller"), Value::Number(0x5000));
            assert_eq!(get(&beyond), Value::Number(0x77));
            raw[regs::index("rax").unwrap()] = 9;
            assert_eq!(worked_out("ret", false, &raw, &held), Value::Number(9));
        }
    }

    #[test]
    fn what_is_not_there_to_read_fails_and_is_not_read_when_not_needed() {
        let raw = [0u64; regs::WORDS];
        let read = memory(0x1000, b"text\0");
        let scene = Scene {
            raw: &raw,
            tid: 1,
            read: &read,
        };
        let eval = |source: &str| Expr::parse(source, false).unwrap().eval(&scene);
        assert_eq!(eval("[0x10]"), Err("cannot read memory at 0x10".into()));
        assert_eq!(eval("str(0)"), Err("cannot read a text at 0x0".into()));
        // The last bytes that are there do not make a whole word.
        assert!(eval("u64[0x1000]").is_err());
        assert_eq!(eval("u32[0x1000]"), Ok(Value::Number(0x7478_6574)));
        assert_eq!(eval("1 / 0"), Err("division by zero".into()));
        // Nothing is read for the side that no longer matters.
        assert_eq!(eval("0 && [0x10]"), Ok(Value::Number(0)));
        assert_eq!(eval("1 || [0x10]"), Ok(Value::Number(1)));
        assert_eq!(
            eval("arg0 != 0 && str(arg0) == \"text\""),
            Ok(Value::Number(0))
        );
        let holds = |source: &str| Expr::parse(source, false).unwrap().holds(&scene);
        assert_eq!(holds("str(0x1000) == \"text\""), Ok(true));
        assert_eq!(holds("2"), Ok(true));
        assert_eq!(holds("0"), Ok(false));
        assert!(holds("[0]").is_err());
    }

    #[test]
    fn a_32_bit_thread_has_registers_and_words_of_its_own() {
        let mut raw = [0u64; regs::WORDS];
        raw[0] = 0x1008;
        raw[3] = 4;
        raw[regs::SP] = 0x1000;
        raw[regs::narrow::LR] = 0x2001;
        let mut held = vec![0u8; 0x20];
        held[..4].copy_from_slice(&0xaau32.to_le_bytes());
        held[4..8].copy_from_slice(&0xbbu32.to_le_bytes());
        // A text of two bytes a character.
        held[8..14].copy_from_slice(&[b'o', 0, b'k', 0, 0, 0]);
        let get = |source: &str| worked_out(source, true, &raw, &held);

        assert_eq!(get("r0"), Value::Number(0x1008));
        assert_eq!(get("arg3 + r3"), Value::Number(8));
        // The fifth argument and on are on the stack, four bytes each.
        assert_eq!(get("arg4"), Value::Number(0xaa));
        assert_eq!(get("arg5"), Value::Number(0xbb));
        assert_eq!(get("[sp + 4]"), Value::Number(0xbb));
        assert_eq!(get("ret"), Value::Number(0x1008));
        assert_eq!(get("caller"), Value::Number(0x2000));
        assert_eq!(get("lr == r14"), Value::Number(1));
        assert_eq!(
            get("wstr(r0)"),
            Value::Text {
                addr: 0x1008,
                text: "ok".into()
            }
        );
        assert!(Expr::parse("x0", true).is_err());
        assert!(Expr::parse("r0", false).is_err());
    }

    #[test]
    fn a_mistake_is_told_when_the_expression_is_read() {
        let wrong = |source: &str| Expr::parse(source, false).expect_err(source);
        assert!(wrong("").contains("empty"));
        assert!(wrong("1 +").contains("still to come"));
        assert!(wrong("(1 + 2").contains(") is missing"));
        assert!(wrong("[sp").contains("] is missing"));
        assert!(wrong("1 2").contains("2 is not where it can be"));
        assert!(wrong("nosuch + 1").contains("nosuch is not known here"));
        assert!(wrong("arg99").contains("not known"));
        assert!(wrong("arg01").contains("not known"));
        assert!(wrong("12abc").contains("is not a number"));
        assert!(wrong("\"open").contains("ends it"));
        assert!(wrong("1 $ 2").contains("$ has no meaning"));
        assert!(wrong("str(pc) + 1").contains("takes a number"));
        assert!(wrong("str(pc) == 1").contains("two numbers or two texts"));
        assert!(wrong("str(pc) < \"a\"").contains("texts are compared with"));
        assert!(wrong("pc contains \"a\"").contains("takes a text on either side"));
        assert!(wrong("str(\"a\")").contains("takes a number"));
        assert!(wrong("frob(1)").contains("is not known"));
        assert!(wrong("frob[1]").contains("is not known"));
        assert!(wrong("ptr(1)").contains("is not known"));
        assert!(wrong(&"(".repeat(200)).contains("too deeply"));
        assert!(wrong(&"!".repeat(200)).contains("too deeply"));
        assert!(Expr::parse("str(pc)", false).unwrap().is_text());
        assert!(!Expr::parse("pc", false).unwrap().is_text());
    }

    #[test]
    fn a_hook_sets_a_register_to_what_its_value_comes_to() {
        let mut raw = [0u64; regs::WORDS];
        let first = regs::index(NATIVE.arguments[0]).unwrap();
        let second = regs::index(NATIVE.arguments[1]).unwrap();
        let result = regs::index(NATIVE.result).unwrap();
        raw[first] = 3;
        raw[second] = 40;
        let read = memory(0, &[]);
        let scene = Scene {
            raw: &raw,
            tid: 1,
            read: &read,
        };
        let set = |source: &str, narrow: bool| {
            Assignment::parse(source, narrow)
                .unwrap_or_else(|e| panic!("{source}: {e}"))
                .work_out(&scene)
                .unwrap_or_else(|e| panic!("{source}: {e}"))
        };
        assert_eq!(set("arg0 = arg1 + 2", false), (first, 42));
        assert_eq!(set(" arg1=arg0==3 ", false), (second, 1));
        assert_eq!(set("ret = -1", false), (result, u64::MAX));
        assert_eq!(set("pc = 0x4000", false), (regs::PC, 0x4000));
        // A 32-bit thread's registers take 32 bits.
        let (_, value) = set("r1 = -1", true);
        assert_eq!(value, 0xffff_ffff);

        let wrong = |source: &str| Assignment::parse(source, false).expect_err(source);
        assert!(wrong("arg0 == 1").contains("sets nothing"));
        assert!(wrong("arg0 <= 1").contains("sets nothing"));
        assert!(wrong("= 1").contains("nothing stands before"));
        assert!(wrong("[sp] = 1").contains("cannot be set"));
        assert!(wrong("tid = 1").contains("cannot be set"));
        assert!(wrong("arg0 = str(arg1)").contains("is a text"));
        assert!(wrong("arg0 = 1 +").contains("still to come"));
        let on_stack = Assignment::parse("arg4 = 1", true).expect_err("arg4");
        assert!(on_stack.contains("on the stack"), "{on_stack}");
    }
}
