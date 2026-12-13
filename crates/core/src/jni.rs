//! The tables through which a library tells Java which of its functions
//! carry out which `native` methods.
//!
//! A library either names a function after the method it is for
//! (`Java_com_example_Foo_bar`), or hands the runtime an array of
//! `JNINativeMethod` with `RegisterNatives`: three pointers each, to the
//! method's name, to its signature such as `(Ljava/lang/String;I)V`, and to
//! the function. The second way needs no names in the library at all, which
//! is why it is the one used to hide them; the arrays themselves are
//! usually constants in the library's data, and are found here by their
//! look.

use droiddbg_proto::MapRegion;

use crate::art::Memory;

/// One entry of such a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeMethod {
    /// Where the entry is.
    pub entry: u64,
    pub name: String,
    pub signature: String,
    /// The function that carries the method out.
    pub function: u64,
}

/// The longest name or signature read.
const MAX_TEXT: usize = 512;
/// How much of a region is read at once.
const CHUNK: usize = 1 << 20;
/// The size of the smallest page; reading stops at the end of one at worst.
const PAGE: u64 = 4096;

/// Whether `name` can be the name of a Java method.
fn is_method_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$' || c == '<')
        && name.len() < 256
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '<' | '>'))
}

/// Reads one type of a signature from the start of `text`; what is left.
fn one_type(text: &str) -> Option<&str> {
    let mut rest = text.trim_start_matches('[');
    let first = rest.chars().next()?;
    rest = &rest[1..];
    match first {
        'Z' | 'B' | 'C' | 'S' | 'I' | 'J' | 'F' | 'D' => Some(rest),
        'L' => {
            let end = rest.find(';')?;
            let class = &rest[..end];
            let valid = !class.is_empty()
                && class
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '$'));
            valid.then(|| &rest[end + 1..])
        }
        _ => None,
    }
}

/// Whether `signature` is a method signature as JNI writes one.
pub fn is_signature(signature: &str) -> bool {
    let Some(mut rest) = signature.strip_prefix('(') else {
        return false;
    };
    while !rest.starts_with(')') {
        match one_type(rest) {
            Some(after) => rest = after,
            None => return false,
        }
    }
    let returned = &rest[1..];
    returned == "V" || one_type(returned) == Some("")
}

/// The C text at `addr`, if there is one within `MAX_TEXT` bytes.
fn text_at(memory: &impl Memory, addr: u64) -> Option<String> {
    let mut buf = [0u8; MAX_TEXT];
    let got = memory.read(addr, &mut buf);
    let end = buf[..got].iter().position(|&b| b == 0)?;
    String::from_utf8(buf[..end].to_vec()).ok()
}

/// Finds the entries of native-method tables in `searched`, the regions
/// to look through, given every region of the process. `width` is the size
/// of a pointer: 8, or 4 in a 32-bit process.
pub fn find_tables(
    memory: &impl Memory,
    regions: &[MapRegion],
    searched: &[MapRegion],
    width: usize,
    max: usize,
) -> (Vec<NativeMethod>, bool) {
    let mut code: Vec<(u64, u64)> = regions
        .iter()
        .filter(|r| r.executable())
        .map(|r| (r.start, r.end))
        .collect();
    code.sort_unstable();
    let readable: Vec<(u64, u64)> = regions
        .iter()
        .filter(|r| r.readable())
        .map(|r| (r.start, r.end))
        .collect();
    let within = |list: &[(u64, u64)], addr: u64| {
        let i = list.partition_point(|r| r.1 <= addr);
        list.get(i).is_some_and(|r| r.0 <= addr)
    };
    let mut found = Vec::new();
    for region in searched.iter().filter(|r| r.readable() && !r.executable()) {
        let mut at = region.start;
        while at < region.end {
            let len = ((region.end - at) as usize).min(CHUNK);
            let mut data = vec![0u8; len];
            let got = memory.read(at, &mut data);
            if got < 3 * width {
                // A page that cannot be read, as a guard page in a thread's
                // stack is: what comes after it may be read again.
                at = (at | (PAGE - 1)) + 1;
                continue;
            }
            data.truncate(got);
            let word = |i: usize| {
                let mut bytes = [0u8; 8];
                bytes[..width].copy_from_slice(&data[i..i + width]);
                u64::from_le_bytes(bytes)
            };
            let mut i = 0;
            while i + 3 * width <= data.len() {
                let (name, signature, function) = (word(i), word(i + width), word(i + 2 * width));
                // The cheap tests first: a function in code, texts in memory.
                let fits = within(&code, function & !1)
                    && within(&readable, name)
                    && within(&readable, signature);
                if fits {
                    let texts = text_at(memory, signature)
                        .filter(|s| is_signature(s))
                        .and_then(|s| Some((text_at(memory, name)?, s)));
                    if let Some((name, signature)) = texts.filter(|(n, _)| is_method_name(n)) {
                        if found.len() >= max {
                            return (found, true);
                        }
                        found.push(NativeMethod {
                            entry: at + i as u64,
                            name,
                            signature,
                            function,
                        });
                        i += 3 * width;
                        continue;
                    }
                }
                i += width;
            }
            // The last entries of a chunk may run on into the next.
            at += (got - got.min(2 * width)).max(width) as u64;
        }
    }
    found.sort_by_key(|m| m.entry);
    found.dedup_by_key(|m| m.entry);
    (found, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::ProcMem;

    #[test]
    fn signatures_are_told_from_other_text() {
        for good in [
            "()V",
            "(I)Z",
            "(Ljava/lang/String;[BJ)Ljava/lang/Object;",
            "([[ILandroid/content/Context;)[Ljava/lang/String;",
            "(Lcom/example/Outer$Inner;)V",
        ] {
            assert!(is_signature(good), "{good}");
        }
        for bad in [
            "",
            "()",
            "(V)V",
            "(Ljava/lang/String)V",
            "(I)VV",
            "hello",
            "(Q)V",
        ] {
            assert!(!is_signature(bad), "{bad}");
        }
        assert!(is_method_name("nativeInit") && is_method_name("<init>"));
        assert!(!is_method_name("") && !is_method_name("no spaces") && !is_method_name("9x"));
    }

    extern "C" fn native_one() {}
    extern "C" fn native_two() {}

    #[repr(C)]
    struct Entry {
        name: *const u8,
        signature: *const u8,
        function: *const (),
    }

    #[test]
    fn a_table_in_memory_is_found_by_its_look() {
        let me = std::process::id() as i32;
        let table = [
            Entry {
                name: b"nativeInit\0".as_ptr(),
                signature: b"(Ljava/lang/String;I)V\0".as_ptr(),
                function: native_one as *const (),
            },
            Entry {
                name: b"check\0".as_ptr(),
                signature: b"()Z\0".as_ptr(),
                function: native_two as *const (),
            },
        ];
        let start = table.as_ptr() as u64;
        let regions = crate::procfs::maps(me).unwrap();
        let searched: Vec<MapRegion> = regions
            .iter()
            .filter(|r| r.start <= start && start < r.end)
            .cloned()
            .collect();
        let memory = ProcMem::open(me, false).unwrap();
        let (found, _) = find_tables(&memory, &regions, &searched, 8, 10_000);
        let ours: Vec<&NativeMethod> = found
            .iter()
            .filter(|m| m.entry >= start && m.entry < start + 48)
            .collect();
        assert_eq!(ours.len(), 2, "{found:?}");
        assert_eq!(ours[0].entry, start);
        assert_eq!(ours[0].name, "nativeInit");
        assert_eq!(ours[0].signature, "(Ljava/lang/String;I)V");
        assert_eq!(ours[0].function, native_one as *const () as usize as u64);
        assert_eq!(
            (ours[1].name.as_str(), ours[1].signature.as_str()),
            ("check", "()Z")
        );
        std::hint::black_box(&table);
    }

    /// Linux's `MADV_GUARD_INSTALL`: the pages fault when touched, yet stay
    /// part of their region, as newer C libraries guard thread stacks.
    const MADV_GUARD_INSTALL: i32 = 102;

    #[test]
    fn a_table_after_a_page_that_cannot_be_read_is_found() {
        let me = std::process::id() as i32;
        let page = PAGE as usize;
        // SAFETY: a fresh private mapping of our own, unmapped below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                3 * page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        // SAFETY: the first page of the mapping above.
        let guarded = unsafe { libc::madvise(base, page, MADV_GUARD_INSTALL) } == 0;
        let entry = (base as u64) + 2 * PAGE;
        let words = [
            b"nativeInit\0".as_ptr() as u64,
            b"()V\0".as_ptr() as u64,
            native_one as *const () as usize as u64,
        ];
        // SAFETY: the third page of the mapping, readable and writable.
        unsafe { std::ptr::copy_nonoverlapping(words.as_ptr(), entry as *mut u64, 3) };
        let regions = crate::procfs::maps(me).unwrap();
        let searched: Vec<MapRegion> = regions
            .iter()
            .filter(|r| r.start <= base as u64 && (base as u64) < r.end)
            .cloned()
            .collect();
        let memory = ProcMem::open(me, false).unwrap();
        let (found, _) = find_tables(&memory, &regions, &searched, 8, 10_000);
        let mut byte = [0u8; 1];
        let first_read = memory.read(base as u64, &mut byte).unwrap_or(0);
        // SAFETY: the mapping made above, no longer used.
        unsafe { libc::munmap(base, 3 * page) };
        assert!(
            found
                .iter()
                .any(|m| m.entry == entry && m.name == "nativeInit"),
            "guard page installed: {guarded}; {found:?}"
        );
        // Where the kernel guards pages that way, the first cannot be read.
        if guarded {
            assert_eq!(first_read, 0);
        }
    }
}
