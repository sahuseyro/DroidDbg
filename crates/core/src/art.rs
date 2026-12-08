//! What the Android runtime keeps of a Java program, read from the target's
//! memory: which class, method or text an address in compiled Java code
//! stands for, and where the runtime describes a thread.
//!
//! The runtime's objects are laid out by its compiler and move between
//! versions. What is taken as fixed here has not moved since Android 12;
//! where a class keeps its number in the file it was read from has, so
//! that is looked for in the target itself.

use std::collections::HashMap;

use crate::mem::ProcMem;

/// Memory an address can be read from.
pub trait Memory {
    /// Fills `buf` from `addr` and says how many bytes of it could be read.
    fn read(&self, addr: u64, buf: &mut [u8]) -> usize;
}

impl Memory for ProcMem {
    fn read(&self, addr: u64, buf: &mut [u8]) -> usize {
        ProcMem::read(self, addr, buf).unwrap_or(0)
    }
}

/// Where an object has its class, and a class the class of all classes.
const CLASS: u64 = 0;
/// Where the class of an array has the class of what the array holds.
const COMPONENT: u64 = 12;
/// Where a class has the runtime's record of the file it was read from.
const DEX_CACHE: u64 = 16;
/// Where that record has the runtime's own description of the file.
const DEX_FILE: u64 = 16;
/// Where that description has the address the file is mapped at.
const DEX_BEGIN: u64 = 8;
/// Between which offsets a class may keep its number in its file.
const TYPE_INDEX: std::ops::RangeInclusive<u64> = 64..=160;
/// How far behind that number a class says which primitive type it is.
const PRIMITIVE: u64 = 20;
/// Where a method has its class, and its number in the file of that class.
const METHOD_CLASS: u64 = 0;
const METHOD_INDEX: u64 = 8;
/// Where a method has the address of the code that runs it.
pub const METHOD_ENTRY: u64 = 24;
/// Where a text has its length, and its characters.
const TEXT_COUNT: u64 = 8;
const TEXT_VALUE: u64 = 16;
/// The longest text read back, in characters.
const MAX_TEXT: usize = 200;
/// The longest name read from a file.
const MAX_NAME: usize = 512;
/// How deep an array of arrays is followed.
const MAX_DIMENSIONS: usize = 8;

/// The primitive types by the number the runtime gives each.
const PRIMITIVES: [&str; 10] = [
    "", "boolean", "byte", "char", "short", "int", "long", "float", "double", "void",
];

/// Where a thread's description has the thread's number.
const THREAD_ID: std::ops::RangeInclusive<usize> = 8..=20;

/// What an address in a Java program stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Thing {
    /// A class, by its name as Java writes it.
    Class(String),
    /// A method, by the name of its class and its own.
    Method(String),
    /// A text, and whether it is longer than what was read of it.
    Text(String, bool),
}

/// A file of Java code as the runtime has it in memory.
#[derive(Debug, Clone, Copy)]
struct Dex {
    /// What the offsets of the file's tables count from.
    ids: u64,
    /// What the offsets of its texts count from.
    data: u64,
    strings: (u32, u32),
    types: (u32, u32),
    methods: (u32, u32),
}

/// A view of the runtime in one target.
pub struct Art<'m, M> {
    memory: &'m M,
    /// Where a class keeps its number in its file, once found.
    type_index: Option<u64>,
    dexes: HashMap<u64, Option<Dex>>,
    classes: HashMap<u64, Option<String>>,
}

impl<'m, M: Memory> Art<'m, M> {
    pub fn new(memory: &'m M) -> Self {
        Art {
            memory,
            type_index: None,
            dexes: HashMap::new(),
            classes: HashMap::new(),
        }
    }

    fn bytes<const N: usize>(&self, addr: u64) -> Option<[u8; N]> {
        let mut buf = [0u8; N];
        (self.memory.read(addr, &mut buf) == N).then_some(buf)
    }

    fn u16_at(&self, addr: u64) -> Option<u16> {
        self.bytes(addr).map(u16::from_le_bytes)
    }

    fn u32_at(&self, addr: u64) -> Option<u32> {
        self.bytes(addr).map(u32::from_le_bytes)
    }

    fn u64_at(&self, addr: u64) -> Option<u64> {
        self.bytes(addr).map(u64::from_le_bytes)
    }

    /// The object a reference at `addr` leads to; none for no object.
    fn reference(&self, addr: u64) -> Option<u64> {
        self.u32_at(addr).filter(|r| *r != 0).map(u64::from)
    }

    /// Whether a class is at `addr`: the class of every class is one
    /// class, and that one is its own.
    fn is_class(&self, addr: u64) -> bool {
        self.reference(addr + CLASS)
            .is_some_and(|of| self.reference(of + CLASS) == Some(of))
    }

    fn dex(&mut self, begin: u64) -> Option<Dex> {
        if let Some(known) = self.dexes.get(&begin) {
            return *known;
        }
        let found = self.open_dex(begin);
        self.dexes.insert(begin, found);
        found
    }

    fn open_dex(&self, begin: u64) -> Option<Dex> {
        let magic: [u8; 8] = self.bytes(begin)?;
        let table = |at: u64| Some((self.u32_at(begin + at)?, self.u32_at(begin + at + 4)?));
        let (strings, types, methods) = (table(0x38)?, table(0x40)?, table(0x58)?);
        let (ids, data) = match &magic[..4] {
            // The short form keeps what its files share after them all.
            b"cdex" => (begin, begin + u64::from(self.u32_at(begin + 0x6c)?)),
            b"dex\n" => {
                let version = std::str::from_utf8(&magic[4..7])
                    .ok()?
                    .parse::<u32>()
                    .ok()?;
                let header = self.u32_at(begin + 0x24)?;
                // Files packed into one count from where the first starts.
                let base = if version >= 41 && header >= 0x78 {
                    begin.checked_sub(u64::from(self.u32_at(begin + 0x74)?))?
                } else {
                    begin
                };
                (base, base)
            }
            _ => return None,
        };
        Some(Dex {
            ids,
            data,
            strings,
            types,
            methods,
        })
    }

    /// The text numbered `index` in `dex`.
    fn dex_string(&self, dex: &Dex, index: u32) -> Option<String> {
        if index >= dex.strings.0 {
            return None;
        }
        let offset = self.u32_at(dex.ids + u64::from(dex.strings.1) + 4 * u64::from(index))?;
        let mut raw = [0u8; MAX_NAME];
        let got = self.memory.read(dex.data + u64::from(offset), &mut raw);
        // In front is the length, in a number of as many bytes as it needs.
        let start = raw[..got].iter().position(|b| b & 0x80 == 0)? + 1;
        let len = raw[start..got].iter().position(|b| *b == 0)?;
        Some(modified_utf8(&raw[start..start + len]))
    }

    /// How `dex` writes the type numbered `index`, as in `Ljava/lang/Object;`.
    fn descriptor(&self, dex: &Dex, index: u32) -> Option<String> {
        if index >= dex.types.0 {
            return None;
        }
        let string = self.u32_at(dex.ids + u64::from(dex.types.1) + 4 * u64::from(index))?;
        self.dex_string(dex, string)
    }

    /// The file the class at `class` was read from.
    fn dex_of(&mut self, class: u64) -> Option<Dex> {
        let cache = self.reference(class + DEX_CACHE)?;
        let file = unmarked(self.u64_at(cache + DEX_FILE)?);
        let begin = unmarked(self.u64_at(file + DEX_BEGIN)?);
        self.dex(begin)
    }

    /// How its file writes the class at `class`, if `at` is where a class
    /// keeps its number in the file.
    fn descriptor_by(&mut self, class: u64, at: u64) -> Option<String> {
        let dex = self.dex_of(class)?;
        let index = self.u32_at(class + at)?;
        self.descriptor(&dex, index)
    }

    /// Where classes keep their number in their file, found from two whose
    /// names are known: the class of all classes, and the class of the
    /// record it has of its file.
    fn type_index(&mut self, class: u64) -> Option<u64> {
        if self.type_index.is_some() {
            return self.type_index;
        }
        let of_classes = self.reference(class + CLASS)?;
        let cache = self.reference(of_classes + DEX_CACHE)?;
        let of_caches = self.reference(cache + CLASS)?;
        self.type_index = TYPE_INDEX.step_by(4).find(|&at| {
            self.descriptor_by(of_classes, at).as_deref() == Some("Ljava/lang/Class;")
                && self.descriptor_by(of_caches, at).as_deref() == Some("Ljava/lang/DexCache;")
        });
        self.type_index
    }

    /// The name of the class at `addr`, as Java writes it.
    pub fn class(&mut self, addr: u64) -> Option<String> {
        self.class_within(addr, MAX_DIMENSIONS)
    }

    fn class_within(&mut self, addr: u64, dimensions: usize) -> Option<String> {
        if let Some(known) = self.classes.get(&addr) {
            return known.clone();
        }
        let found = self.read_class(addr, dimensions);
        self.classes.insert(addr, found.clone());
        found
    }

    fn read_class(&mut self, addr: u64, dimensions: usize) -> Option<String> {
        if !self.is_class(addr) {
            return None;
        }
        let at = self.type_index(addr)?;
        if self.reference(addr + DEX_CACHE).is_some() {
            return self.descriptor_by(addr, at).map(|d| readable(&d));
        }
        // Arrays and primitive types are from no file.
        if let Some(component) = self.reference(addr + COMPONENT) {
            let of = self.class_within(component, dimensions.checked_sub(1)?)?;
            return Some(format!("{of}[]"));
        }
        let primitive = self.u32_at(addr + at + PRIMITIVE)? & 0xffff;
        PRIMITIVES
            .get(primitive as usize)
            .filter(|name| !name.is_empty())
            .map(|name| name.to_string())
    }

    /// The method the runtime describes at `addr`, by the name of its
    /// class and its own.
    pub fn method(&mut self, addr: u64) -> Option<String> {
        let class = self.reference(addr + METHOD_CLASS)?;
        // Every method has code that runs it, if only the interpreter's.
        self.u64_at(addr + METHOD_ENTRY)
            .filter(|entry| *entry != 0)?;
        let name = self.class(class)?;
        let dex = self.dex_of(class)?;
        let index = self.u32_at(addr + METHOD_INDEX)?;
        if index >= dex.methods.0 {
            return None;
        }
        let id = dex.ids + u64::from(dex.methods.1) + 8 * u64::from(index);
        // The file says which class each of its methods is of: it has to
        // be the one the runtime says, or this is no method.
        let of = self.descriptor(&dex, u32::from(self.u16_at(id)?))?;
        let at = self.type_index(class)?;
        if self.descriptor_by(class, at)? != of {
            return None;
        }
        let method = self.dex_string(&dex, self.u32_at(id + 4)?)?;
        Some(format!("{name}.{method}"))
    }

    /// Whether what the runtime describes at `addr` is a method of a
    /// class. It describes in the same form code of its own, which stands
    /// in for a method a program has not used yet.
    pub fn is_method_of_a_class(&mut self, addr: u64) -> bool {
        self.reference(addr + METHOD_CLASS)
            .is_some_and(|class| self.class(class).is_some())
    }

    /// The text of the `java.lang.String` at `addr`, and whether it is
    /// longer than what is returned of it.
    pub fn text(&mut self, addr: u64) -> Option<(String, bool)> {
        let class = self.reference(addr + CLASS)?;
        if self.class(class)? != "java.lang.String" {
            return None;
        }
        // The lowest bit says whether a character takes two bytes.
        let count = self.u32_at(addr + TEXT_COUNT)?;
        let (len, wide) = ((count >> 1) as usize, count & 1 == 1);
        let kept = len.min(MAX_TEXT);
        let mut raw = vec![0u8; if wide { kept * 2 } else { kept }];
        if self.memory.read(addr + TEXT_VALUE, &mut raw) != raw.len() {
            return None;
        }
        let text = if wide {
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            raw.iter().map(|b| char::from(*b)).collect()
        };
        Some((text, len > kept))
    }

    /// What `addr` stands for, if it is something of a Java program.
    pub fn thing(&mut self, addr: u64) -> Option<Thing> {
        // A method starts with its class as an object does, so what makes
        // a method is asked for first.
        if let Some(method) = self.method(addr) {
            return Some(Thing::Method(method));
        }
        if let Some(class) = self.class(addr) {
            return Some(Thing::Class(class));
        }
        self.text(addr).map(|(text, cut)| Thing::Text(text, cut))
    }
}

/// An address without the mark its highest byte may carry. An AArch64
/// processor leaves that byte out of an address when told to, and Android
/// marks in it what its allocator hands out: the runtime's own structures
/// are pointed at with such a mark, memory is read without.
pub fn unmarked(addr: u64) -> u64 {
    addr & 0x00ff_ffff_ffff_ffff
}

/// Whether the runtime may describe the thread numbered `tid` at `addr`:
/// such a description has the thread's number near its start. The C
/// library's record of a thread has it there too; what tells the two
/// apart is what else they hold.
pub fn is_thread(memory: &impl Memory, addr: u64, tid: i32) -> bool {
    let addr = unmarked(addr);
    let mut head = [0u8; 24];
    if addr == 0 || addr % 8 != 0 || memory.read(addr, &mut head) != head.len() {
        return false;
    }
    let word = |at: usize| u32::from_le_bytes(head[at..at + 4].try_into().unwrap());
    THREAD_ID.step_by(4).any(|at| word(at) == tid as u32)
}

/// The addresses among `words` at which the runtime may describe the
/// thread numbered `tid`, without their marks; `words` are that thread's
/// own storage. `plausible` says whether an address is worth a look.
pub fn threads_among(
    memory: &impl Memory,
    words: &[u8],
    tid: i32,
    plausible: impl Fn(u64) -> bool,
) -> Vec<u64> {
    let mut found: Vec<u64> = words
        .chunks_exact(8)
        .map(|word| unmarked(u64::from_le_bytes(word.try_into().unwrap())))
        .filter(|addr| plausible(*addr) && is_thread(memory, *addr, tid))
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// A descriptor as Java writes the type: `[Ljava/lang/String;` is
/// `java.lang.String[]`.
fn readable(descriptor: &str) -> String {
    let element = descriptor.trim_start_matches('[');
    let dimensions = descriptor.len() - element.len();
    let name = match element.strip_prefix('L') {
        Some(class) => class.trim_end_matches(';').replace('/', "."),
        None => match element {
            "Z" => "boolean",
            "B" => "byte",
            "C" => "char",
            "S" => "short",
            "I" => "int",
            "J" => "long",
            "F" => "float",
            "D" => "double",
            "V" => "void",
            other => other,
        }
        .to_string(),
    };
    name + &"[]".repeat(dimensions)
}

/// Text as files of Java code hold it: UTF-8, but for the zero character
/// and those beyond the first 65536, which are written as their two
/// halves.
fn modified_utf8(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len());
    let mut bytes = raw.iter().map(|b| u16::from(*b));
    while let Some(first) = bytes.next() {
        let mut next = || bytes.next().unwrap_or(0) & 0x3f;
        units.push(match first >> 4 {
            0..=7 => first,
            12 | 13 => (first & 0x1f) << 6 | next(),
            _ => (first & 0x0f) << 12 | next() << 6 | next(),
        });
    }
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// Memory made up of what is written to it.
    #[derive(Default)]
    struct Made(RefCell<BTreeMap<u64, u8>>);

    impl Made {
        fn put(&self, addr: u64, bytes: &[u8]) {
            let mut held = self.0.borrow_mut();
            for (i, byte) in bytes.iter().enumerate() {
                held.insert(addr + i as u64, *byte);
            }
        }
        fn u32(&self, addr: u64, value: u32) {
            self.put(addr, &value.to_le_bytes());
        }
        fn u64(&self, addr: u64, value: u64) {
            self.put(addr, &value.to_le_bytes());
        }
    }

    impl Memory for Made {
        fn read(&self, addr: u64, buf: &mut [u8]) -> usize {
            let held = self.0.borrow();
            for (i, slot) in buf.iter_mut().enumerate() {
                match held.get(&(addr + i as u64)) {
                    Some(byte) => *slot = *byte,
                    None => return i,
                }
            }
            buf.len()
        }
    }

    const DEX: u64 = 0x7000_0000;
    const OF_CLASSES: u64 = 0x1000;
    const OF_CACHES: u64 = 0x1100;
    const OF_TEXTS: u64 = 0x1200;
    const OF_BYTES: u64 = 0x1300;
    const OF_BYTE_ARRAYS: u64 = 0x1400;
    const CACHE: u64 = 0x2000;
    const FILE: u64 = 0x7100_0000;
    const AT: u64 = 76;

    /// A file with the given texts, of which the first `types` are also
    /// its types, and one method: the type numbered 2, by the last text.
    fn dex(memory: &Made, texts: &[&str], types: u32) {
        memory.put(DEX, b"dex\n039\0");
        let (ids, type_ids, method_ids, data) = (0x70u32, 0x100u32, 0x180u32, 0x200u32);
        memory.u32(DEX + 0x24, 0x70);
        memory.u32(DEX + 0x38, texts.len() as u32);
        memory.u32(DEX + 0x3c, ids);
        memory.u32(DEX + 0x40, types);
        memory.u32(DEX + 0x44, type_ids);
        memory.u32(DEX + 0x58, 1);
        memory.u32(DEX + 0x5c, method_ids);
        let mut at = data;
        for (i, text) in texts.iter().enumerate() {
            memory.u32(DEX + u64::from(ids) + 4 * i as u64, at);
            memory.put(DEX + u64::from(at), &[text.len() as u8]);
            memory.put(DEX + u64::from(at) + 1, text.as_bytes());
            memory.put(DEX + u64::from(at) + 1 + text.len() as u64, &[0]);
            at += text.len() as u32 + 2;
        }
        for i in 0..types {
            memory.u32(DEX + u64::from(type_ids) + 4 * u64::from(i), i);
        }
        memory.put(DEX + u64::from(method_ids), &2u16.to_le_bytes());
        memory.u32(DEX + u64::from(method_ids) + 4, texts.len() as u32 - 1);
    }

    fn class(memory: &Made, addr: u64, index: u32) {
        memory.put(addr, &[0u8; 180]);
        memory.u32(addr, OF_CLASSES as u32);
        memory.u32(addr + DEX_CACHE, CACHE as u32);
        memory.u32(addr + AT, index);
    }

    fn runtime() -> Made {
        let memory = Made::default();
        dex(
            &memory,
            &[
                "Ljava/lang/Class;",
                "Ljava/lang/DexCache;",
                "Ljava/lang/String;",
                "length",
            ],
            3,
        );
        memory.u64(FILE + DEX_BEGIN, DEX);
        memory.u32(CACHE, OF_CACHES as u32);
        memory.u64(CACHE + DEX_FILE, FILE);
        class(&memory, OF_CLASSES, 0);
        class(&memory, OF_CACHES, 1);
        class(&memory, OF_TEXTS, 2);
        // The class of bytes is from no file, and neither is that of
        // arrays of them.
        class(&memory, OF_BYTES, 0xffff);
        memory.u32(OF_BYTES + DEX_CACHE, 0);
        memory.u32(OF_BYTES + AT + PRIMITIVE, 2);
        class(&memory, OF_BYTE_ARRAYS, 0xffff);
        memory.u32(OF_BYTE_ARRAYS + DEX_CACHE, 0);
        memory.u32(OF_BYTE_ARRAYS + COMPONENT, OF_BYTES as u32);
        memory
    }

    #[test]
    fn a_class_goes_by_its_name_in_java() {
        let memory = runtime();
        let mut art = Art::new(&memory);
        assert_eq!(art.class(OF_TEXTS).as_deref(), Some("java.lang.String"));
        assert_eq!(art.class(OF_CLASSES).as_deref(), Some("java.lang.Class"));
        assert_eq!(art.class(OF_BYTE_ARRAYS).as_deref(), Some("byte[]"));
        assert_eq!(art.thing(OF_BYTES), Some(Thing::Class("byte".into())));
        // What only points at a class is an object, not a class.
        assert_eq!(art.class(CACHE), None);
        assert_eq!(art.class(0x9000), None);
    }

    #[test]
    fn a_method_goes_by_its_class_and_name() {
        let memory = runtime();
        let method = 0x5000;
        memory.u32(method + METHOD_CLASS, OF_TEXTS as u32);
        memory.u32(method + METHOD_INDEX, 0);
        memory.u64(method + METHOD_ENTRY, 0x4000);
        let mut art = Art::new(&memory);
        assert_eq!(
            art.thing(method),
            Some(Thing::Method("java.lang.String.length".into()))
        );
        // The file has that method as one of another class than this.
        memory.u32(method + METHOD_CLASS, OF_CACHES as u32);
        assert_eq!(Art::new(&memory).method(method), None);
    }

    #[test]
    fn a_text_is_read_in_either_width() {
        let memory = runtime();
        let (narrow, wide) = (0x6000, 0x6100);
        memory.u32(narrow, OF_TEXTS as u32);
        memory.u32(narrow + TEXT_COUNT, 5 << 1);
        memory.put(narrow + TEXT_VALUE, b"read ");
        memory.u32(wide, OF_TEXTS as u32);
        memory.u32(wide + TEXT_COUNT, 2 << 1 | 1);
        memory.put(wide + TEXT_VALUE, &[0x1f, 0x01, 0x41, 0x00]);
        let mut art = Art::new(&memory);
        assert_eq!(art.thing(narrow), Some(Thing::Text("read ".into(), false)));
        assert_eq!(art.text(wide), Some(("ğA".into(), false)));
        // An object of another class is no text.
        memory.u32(narrow, OF_CACHES as u32);
        assert_eq!(Art::new(&memory).text(narrow), None);
    }

    #[test]
    fn a_thread_is_known_by_its_number() {
        let memory = Made::default();
        let thread = 0x8000;
        memory.put(thread, &[0u8; 64]);
        memory.u32(thread + 12, 4242);
        assert!(is_thread(&memory, thread, 4242));
        assert!(!is_thread(&memory, thread, 4243));
        // Its address is kept with a mark in the highest byte.
        let marked = thread | 0xb4 << 56;
        assert!(is_thread(&memory, marked, 4242));
        let mut storage = Vec::new();
        for word in [0u64, 0x1234, thread + 8, marked, thread] {
            storage.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(threads_among(&memory, &storage, 4242, |_| true), [thread]);
        assert!(threads_among(&memory, &storage, 4242, |_| false).is_empty());
    }

    #[test]
    fn a_file_is_found_through_a_marked_address() {
        let memory = runtime();
        memory.u64(CACHE + DEX_FILE, FILE | 0xb4 << 56);
        let mut art = Art::new(&memory);
        assert_eq!(art.class(OF_TEXTS).as_deref(), Some("java.lang.String"));
    }

    #[test]
    fn names_from_a_file_read_as_java_writes_them() {
        assert_eq!(readable("[[I"), "int[][]");
        assert_eq!(readable("Ljava/util/Map$Entry;"), "java.util.Map$Entry");
        assert_eq!(modified_utf8(&[b'a', 0xc0, 0x80, 0xc4, 0x9f]), "a\0ğ");
    }
}
